# FF Panel — Android app

Yeh ek WebView shell hai jo `app/src/main/assets/panel.html` ko fullscreen kholta hai.
Panel ka saara logic us HTML me hai — app sirf wrapper + clipboard + download bridge hai.

## APK kaise banaye
Repo push karte hi GitHub Actions khud debug APK bana deta hai:
Actions tab -> `build-apk` run -> neeche `ffpanel-debug-apk` artifact download.

Poora step-by-step Hinglish guide: `APK-KAISE-BANAYE.md` (kit ke saath diya hai).

## Naam / package badalna
- App naam: `app/src/main/res/values/strings.xml` ki `app_name`
- Package: `app/build.gradle` ki `namespace` + `applicationId`, aur Java folder ka path
