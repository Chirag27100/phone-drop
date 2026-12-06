// mqtt-lite 1.0 (change the version in the file name when editing: it is cached for good): the small slice of MQTT 3.1.1 over WebSocket that Phone Remote needs
// (connect, subscribe, publish QoS 0, receive, keep-alive, reconnect). About 4 KB,
// replacing the 330 KB mqtt.js. API mirrors the parts of mqtt.js the app used:
//   const c = mqttLite.connect(url, { clientId, keepalive, reconnectPeriod, connectTimeout })
//   c.on('connect' | 'close' | 'offline' | 'message', fn)   message: (topic, Uint8Array)
//   c.subscribe(topic); c.publish(topic, Uint8Array | string); c.reconnect(); c.end(); c.connected
(function () {
  'use strict';
  const enc = new TextEncoder(), dec = new TextDecoder();

  const str = s => { const b = enc.encode(s); return [b.length >> 8, b.length & 255, ...b]; };
  function packet(type, body) {
    const len = [];
    let n = body.length;
    do { let d = n % 128; n = Math.floor(n / 128); if (n > 0) d |= 128; len.push(d); } while (n > 0);
    const out = new Uint8Array(1 + len.length + body.length);
    out[0] = type; out.set(len, 1); out.set(body, 1 + len.length);
    return out;
  }

  function connect(url, opts = {}) {
    const o = { clientId: 'mqtt-lite-' + Math.random().toString(16).slice(2, 10), keepalive: 30,
      reconnectPeriod: 1500, connectTimeout: 10000, ...opts };
    const handlers = {};
    let ws = null, ended = false, buf = new Uint8Array(0), nextId = 1;
    let pingTimer = null, connTimer = null, retryTimer = null, lastIn = 0;
    const emit = (ev, ...a) => (handlers[ev] || []).forEach(fn => { try { fn(...a); } catch (e) { setTimeout(() => { throw e; }); } });
    const client = {
      connected: false,
      on(ev, fn) { (handlers[ev] = handlers[ev] || []).push(fn); return client; },
      subscribe(topic) {
        const id = nextId++ & 0xffff || 1;
        send(packet(0x82, [id >> 8, id & 255, ...str(topic), 0]));
      },
      publish(topic, payload) {
        const p = typeof payload === 'string' ? enc.encode(payload) : payload;
        const head = str(topic), body = new Uint8Array(head.length + p.length);
        body.set(head); body.set(p, head.length);
        send(packet(0x30, body));
      },
      reconnect() { if (!client.connected && !ended) { clearTimeout(retryTimer); drop(); open(); } },
      end() {
        ended = true; clearTimeout(retryTimer);
        try { if (client.connected) send(packet(0xe0, [])); } catch (e) {} // DISCONNECT
        client.connected = false; drop();
      },
    };

    function send(bytes) { if (ws && ws.readyState === 1) ws.send(bytes); }

    function drop() { // close the socket quietly
      clearInterval(pingTimer); clearTimeout(connTimer);
      if (ws) { ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null; try { ws.close(); } catch (e) {} }
      ws = null; buf = new Uint8Array(0);
    }

    function lost() { // connection gone: tell the app, try again shortly
      const was = client.connected;
      client.connected = false;
      drop();
      emit('close');
      if (was) emit('offline');
      if (!ended && o.reconnectPeriod > 0) { clearTimeout(retryTimer); retryTimer = setTimeout(open, o.reconnectPeriod); }
    }

    function open() {
      if (ended) return;
      try { ws = new WebSocket(url, 'mqtt'); } catch (e) { lost(); return; }
      ws.binaryType = 'arraybuffer';
      connTimer = setTimeout(lost, o.connectTimeout);
      ws.onopen = () => {
        // CONNECT: protocol "MQTT" level 4, clean session, keep-alive, client id
        send(packet(0x10, [...str('MQTT'), 4, 0x02, o.keepalive >> 8, o.keepalive & 255, ...str(o.clientId)]));
      };
      ws.onmessage = e => {
        lastIn = Date.now();
        const add = new Uint8Array(e.data), all = new Uint8Array(buf.length + add.length);
        all.set(buf); all.set(add, buf.length); buf = all;
        parse();
      };
      ws.onclose = ws.onerror = () => lost();
    }

    function parse() { // one WebSocket message can hold several packets, or part of one
      for (;;) {
        if (buf.length < 2) return;
        let len = 0, mul = 1, i = 1, d;
        do {
          if (i >= buf.length) return;
          d = buf[i++]; len += (d & 127) * mul; mul *= 128;
        } while (d & 128);
        if (buf.length < i + len) return;
        handle(buf[0], buf.subarray(i, i + len));
        buf = buf.slice(i + len);
      }
    }

    function handle(type, body) {
      const kind = type >> 4;
      if (kind === 2) { // CONNACK
        clearTimeout(connTimer);
        if (body[1] !== 0) { lost(); return; }
        client.connected = true;
        lastIn = Date.now();
        clearInterval(pingTimer);
        pingTimer = setInterval(() => {
          if (Date.now() - lastIn > o.keepalive * 1500) { lost(); return; } // no reply for 1.5x keep-alive
          send(packet(0xc0, []));
        }, o.keepalive * 500);
        emit('connect');
      } else if (kind === 3) { // PUBLISH (we subscribe at QoS 0; skip a packet id if the broker sends QoS 1)
        const tl = (body[0] << 8) | body[1];
        const topic = dec.decode(body.subarray(2, 2 + tl));
        const qos = (type >> 1) & 3;
        emit('message', topic, body.slice(2 + tl + (qos ? 2 : 0)));
      }
      // SUBACK (9), PINGRESP (13): nothing to do
    }

    open();
    return client;
  }

  window.mqttLite = { connect };
})();
