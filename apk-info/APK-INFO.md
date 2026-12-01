# LINE APK — info only (binary NOT included; copyrighted by LINE Corp.)

- Package: jp.naver.line.android
- Version: 26.11.0 (versionCode 261100124), minSdk 32 targetSdk 36, arm64-v8a

## Split APK SHA-256 (as pulled from device)
```
fbc229f8563c0980307059bce781f899a455db44ad40579a604f6d7f30ea86ea  base.apk
da406f25d22f85d7376d3d5f2e3b3baf23cad2b653962ed7d53f82ffe2772257  split_config.arm64_v8a.apk
a0f20d4e2a9d47ab6b26de887d08074fec87c0efe40b746339219ab1f96bae6a  split_config.hdpi.apk
a3c3225f3597c455caf084e12868a5181bc9435349a07da362341e0fe8893565  split_config.ldpi.apk
607550622ca1ed61e7193e837d43f64ea607d672579dcb9a5c783b4978f8206b  split_config.mdpi.apk
ebf45922716b0d8c97dddf04442cde6c30a6f96972eb0a3f4b771255a1a44434  split_config.tvdpi.apk
54b8cf61a37e3b079acc726d8ab63ce6bac91de31c2688f026c8e64b7961e8a3  split_config.xhdpi.apk
38d446d9f0a9388a55b9143873a4b69ad235b9ab43c4ba046c7e7cee730cb43d  split_config.xxhdpi.apk
```

## How to obtain
Pull from a device where LINE is installed:
```bash
adb shell pm path jp.naver.line.android   # lists base + split paths
for p in $(adb shell pm path jp.naver.line.android | sed s/package://); do adb pull "$p"; done
```

## Native libraries (arm64-v8a split) — protocol-relevant
```
liblegy.so        LEGY transport (LINE Event GateWaY)
libcrypto3line.so / libssl3line.so   forked BoringSSL (TLS + cert pinning)
libltsm.so, libmm.so   (support)
```
