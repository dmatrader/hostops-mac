"""Portable, read-only service view. Control is always owned by the native backend."""
import os


def service_view(services, platform):
    rows = []
    for item in services:
        if platform == "mac":
            state = "running" if item.get("running") else "stopped"
            if item.get("identity_conflict"):
                state = "unknown"
            name = item.get("remark") or item.get("name")
            url = item.get("web_url")
        else:
            state = item.get("actual_state") or "unknown"
            name = item.get("name")
            url = item.get("frontend_url")
        rows.append({"id": item["id"], "name": name, "state": state, "url": url})
    return {"schema": "hostops.services.v1", "release": os.environ["HOSTOPS_RELEASE"],
            "platform": platform, "services": rows}
