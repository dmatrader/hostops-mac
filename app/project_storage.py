"""Metadata-only external project usage, cached off the request path."""
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import plistlib
import subprocess
import threading
from zoneinfo import ZoneInfo

TZ = ZoneInfo('Asia/Taipei')


def timestamp():
    return datetime.now(TZ).isoformat(timespec='seconds')


def compare(rows, previous):
    old = {r['id']: r for r in (previous or {}).get('projects', [])}
    for row in rows:
        before = old.get(row['id'], {})
        comparable = (row['status'] == 'ok' and before.get('status') == 'ok'
                      and row['paths'] == before.get('paths'))
        row['daily_growth_bytes'] = row['bytes'] - before['bytes'] if comparable else None
    return rows


def measure(path, mount):
    if path.resolve() != path or not path.is_relative_to(mount):
        raise ValueError('路径包含符号链接或越界')
    try:
        st = path.stat()
    except FileNotFoundError:
        return 0
    if st.st_dev != mount.stat().st_dev:
        raise ValueError('目录不在目标卷')
    result = subprocess.run(['/usr/bin/du', '-sk', str(path)], capture_output=True, timeout=45)
    if result.returncode:
        raise OSError('目录统计不完整或无权访问')
    return int(result.stdout.split()[0]) * 1024


class ProjectStorage:
    def __init__(self, app_dir):
        self.app_dir = Path(app_dir)
        self.registry = self.app_dir.parent / '外置盘管理' / '项目存储登记.json'
        self.directory = self.app_dir / 'runtime' / 'project-storage'
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.state = {'status': 'not_scanned', 'projects': [], 'checked_at': None}
        try:
            self.state = json.loads((self.directory / 'latest.json').read_text())
            self.state['status'] = 'stale'
        except (OSError, ValueError):
            pass

    def snapshot(self):
        with self.lock:
            return {**self.state, 'interval_minutes': 30,
                    'coverage': '仅统计登记路径（含登记的历史归档）；不含未登记目录。按文件系统分配块统计，APFS克隆/硬链接不等于可回收空间。每日增长比较台北时间前一天最后一次成功扫描；缺失时不推算。'}

    def _identity(self, config):
        r = subprocess.run(['/usr/sbin/diskutil', 'info', '-plist', config['volume_uuid']],
                           capture_output=True, timeout=8, check=True)
        d = plistlib.loads(r.stdout)
        mount = Path(config['mount'])
        if (d.get('VolumeUUID', '').upper() != config['volume_uuid'].upper()
                or d.get('MountPoint') != str(mount) or not os.path.ismount(mount)):
            raise ValueError('外置盘未正确挂载，保留旧统计')
        return mount

    def scan(self):
        with self.lock:
            self.state['status'] = 'scanning'
        try:
            config = json.loads(self.registry.read_text())
            mount = self._identity(config)
            rows = []
            for key, entry in config['projects'].items():
                paths = [str(mount / config['root'] / entry['directory'])]
                paths += [str(mount / p) for p in entry.get('archive_directories', [])]
                row = {'id': key, 'name': entry.get('name', entry['directory']), 'paths': paths}
                try:
                    row.update(bytes=sum(measure(Path(p), mount) for p in paths), status='ok')
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    row.update(bytes=None, status='error', error=str(exc)[:160])
                rows.append(row)
            self._identity(config)  # Never record an unmounted scan as zero usage.
            now = datetime.now(TZ)
            previous_date = (now.date() - timedelta(days=1)).isoformat()
            previous = None
            try:
                previous = json.loads((self.directory / f'usage-{previous_date}.json').read_text())
                if previous.get('volume_uuid') != config['volume_uuid']:
                    previous = None
            except (OSError, ValueError):
                pass
            compare(rows, previous)
            result = {'status': 'ok' if all(r['status'] == 'ok' for r in rows) else 'partial',
                      'checked_at': timestamp(), 'comparison_date': previous_date if previous else None,
                      'volume_uuid': config['volume_uuid'], 'projects': rows}
            self.directory.mkdir(parents=True, exist_ok=True)
            # Preserve last successful measurement per project on a partial day.
            daily = dict(result, projects=[dict(r) for r in rows])
            target = self.directory / f'usage-{now.date().isoformat()}.json'
            try:
                earlier = json.loads(target.read_text())
                old = {r['id']: r for r in earlier.get('projects', [])}
                for i, row in enumerate(daily['projects']):
                    if row['status'] != 'ok' and old.get(row['id'], {}).get('status') == 'ok':
                        daily['projects'][i] = old[row['id']]
            except (OSError, ValueError):
                pass
            self._write(target, daily)
            self._write(self.directory / 'latest.json', result)
            with self.lock:
                self.state = result
            for file in self.directory.glob('usage-????-??-??.json'):
                try:
                    date = datetime.strptime(file.stem[6:], '%Y-%m-%d').date()
                    if (now.date() - date).days > 90:
                        file.unlink()
                except ValueError:
                    pass
        except (OSError, ValueError, subprocess.SubprocessError, plistlib.InvalidFileException) as exc:
            with self.lock:
                self.state.update(status='unavailable', error=str(exc)[:180], attempted_at=timestamp())

    @staticmethod
    def _write(path, value):
        temp = path.with_suffix('.next')
        temp.write_text(json.dumps(value, ensure_ascii=False))
        temp.replace(path)

    def start(self):
        def loop():
            while not self.stop.is_set():
                self.scan()
                self.stop.wait(1800)
        threading.Thread(target=loop, daemon=True, name='project-storage').start()
