// Phone Remote Drop: writes received files to the browser's private storage (OPFS) as they
// arrive, so a 2 GB video never has to fit in memory. Sync access handles only exist in
// workers, and they work in Chrome, Edge, Firefox and iPhone/iPad Safari (16.4+).
'use strict';
const open = new Map(); // storage name -> FileSystemSyncAccessHandle
let dirP = null;
const dir = () => dirP || (dirP = navigator.storage.getDirectory().then(r => r.getDirectoryHandle('drop', { create: true })));

self.onmessage = async e => {
  const { op, rid, name } = e.data;
  try {
    let out;
    if (op === 'open') {
      if (!open.has(name)) {
        const fh = await (await dir()).getFileHandle(name, { create: true });
        const h = await fh.createSyncAccessHandle();
        if (!e.data.keep) h.truncate(0);
        open.set(name, h);
      }
      out = open.get(name).getSize();
    } else if (op === 'write') {
      const h = open.get(name);
      if (!h) throw new Error('not open');
      h.write(new Uint8Array(e.data.data), { at: e.data.offset });
    } else if (op === 'flush') {
      const h = open.get(name);
      if (h) h.flush();
    } else if (op === 'close') {
      const h = open.get(name);
      if (h) { h.flush(); h.close(); open.delete(name); }
    } else if (op === 'delete') {
      const h = open.get(name);
      if (h) { h.close(); open.delete(name); }
      try { await (await dir()).removeEntry(name); } catch (err) { /* already gone */ }
    } else if (op === 'list') {
      out = [];
      for await (const [n] of (await dir()).entries()) out.push(n);
    } else if (op === 'probe') {
      // Can this browser write here at all? (Private windows often can't.)
      const fh = await (await dir()).getFileHandle('.probe', { create: true });
      const h = await fh.createSyncAccessHandle(); h.close();
      await (await dir()).removeEntry('.probe');
      out = true;
    }
    self.postMessage({ rid, ok: true, out });
  } catch (err) {
    self.postMessage({ rid, ok: false, err: ((err && err.name) ? err.name + ': ' : '') + String((err && err.message) || err) });
  }
};
