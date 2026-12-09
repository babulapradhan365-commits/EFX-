Rebuild the APK without Android SDK:
  python3 toolchain/dexbuild.py      -> build/classes.dex
  python3 toolchain/axmlbuild.py     -> build/AndroidManifest.xml
  openssl genrsa -out build/key.pem 2048   (or reuse your own)
  python3 toolchain/packapk.py       -> signed ffpanel.apk
