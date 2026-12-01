'use strict';
// LINE Thrift plaintext tap (frida 16, built-in Java bridge).
//  - org.apache.thrift.o.b/a : readable struct dump (field names preserved)
//  - o98.c.write + flush      : raw Thrift Compact frame per thread (hex)

function hexOf(bytes, off, len) {
  var s = '';
  for (var i = 0; i < len; i++) s += ('0' + (bytes[off + i] & 0xff).toString(16)).slice(-2);
  return s;
}

Java.perform(function () {
  var txBuf = {}; // tid -> hex string accumulator

  function dump(obj) {
    if (obj === null) return '(null)';
    try {
      var cls = obj.$className;
      var casted = cls ? Java.cast(obj, Java.use(cls)) : obj;
      return '' + casted.toString();
    } catch (e) {
      try { return '' + obj.toString(); } catch (e2) { return '<toString err ' + e2 + '>'; }
    }
  }

  try {
    var O = Java.use('org.apache.thrift.o');
    O.b.overload('java.lang.String', 'org.apache.thrift.e').implementation = function (name, args) {
      send({ k: 'CALL', m: name, v: dump(args) });
      return this.b(name, args);
    };
    O.a.overload('java.lang.String', 'org.apache.thrift.e').implementation = function (name, res) {
      var r = this.a(name, res);
      send({ k: 'REPLY', m: name, v: dump(res) });
      return r;
    };
    send({ k: 'INFO', v: 'hooked org.apache.thrift.o b/a' });
  } catch (e) { send({ k: 'ERR', v: 'o hook: ' + e }); }

  try {
    var TC = Java.use('o98.c');
    TC.write.overload('[B', 'int', 'int').implementation = function (b, off, len) {
      var tid = Process.getCurrentThreadId();
      txBuf[tid] = (txBuf[tid] || '') + hexOf(b, off, len);
      return this.write(b, off, len);
    };
    // flush() lives on the abstract base jh8.d; hook it there.
    var TB = Java.use('jh8.d');
    TB.flush.implementation = function () {
      var tid = Process.getCurrentThreadId();
      if (txBuf[tid]) { send({ k: 'FRAME', tid: tid, hex: txBuf[tid] }); txBuf[tid] = ''; }
      return this.flush();
    };
    send({ k: 'INFO', v: 'hooked o98.c.write + jh8.d.flush' });
  } catch (e) { send({ k: 'ERR', v: 'tx hook: ' + e }); }
});
