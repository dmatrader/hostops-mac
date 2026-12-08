// Schedule only one request per refresh callback, including on slow hosts.
globalThis.hostopsPoll = function (refresh, interval) {
  let pending = false;
  return setInterval(async () => {
    if (pending || document.hidden) return;
    pending = true;
    try {
      await refresh();
    } finally {
      pending = false;
    }
  }, interval);
};

// Preserve focus and selection while a service grid is unchanged.
globalThis.hostopsRender = (() => {
  const previous = new WeakMap();
  return (element, html, update) => {
    if (previous.get(element) === html) return;
    update(element, html);
    previous.set(element, html);
  };
})();
