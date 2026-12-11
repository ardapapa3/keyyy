# Ollie ESP — Android Studio project

## Toolchain
- Android Studio + JDK 17
- Android SDK Platform 35 (app targetSdk is 34)
- Android NDK side-by-side
- CMake 3.22.1
- OpenCV Android SDK 4.x

## OpenCV module setup
This archive intentionally does not redistribute OpenCV binaries. Download the official OpenCV Android SDK.
Copy the complete `sdk` directory from the extracted SDK into this project as `opencv/sdk`.

Expected paths:
- `opencv/sdk/java/build.gradle`
- `opencv/sdk/native/jni/OpenCVConfig.cmake`
- `opencv/sdk/native/jni/include`

The Gradle settings include `:opencv` from `opencv/sdk/java`; CMake loads native headers and libraries from `opencv/sdk/native/jni`.

## Build
1. Open this directory in Android Studio.
2. Install NDK and CMake 3.22.1 from SDK Manager.
3. Add the OpenCV SDK as described above.
4. Sync Gradle.
5. Build > Build Bundle(s) / APK(s) > Build APK(s).

## Runtime
1. Grant overlay permission.
2. Enable Ollie ESP in Android Accessibility settings.
3. Start overlay.
4. Start screen analysis and approve the MediaProjection prompt.

## Detection behavior
- Native code uses HSV red segmentation, morphology and contour filtering.
- It rejects the top 10% of the frame, small fragments, and non-horizontal candidates.
- The candidate aspect-ratio window is 2:1–10:1. Mobile Legends health bars are typically wider than 4:1 in the supplied screenshots; enforcing 2:1–4:1 would reject many visible bars.
- Boxes are health-bar candidates, not confirmed hero identities. Neutral monsters, red UI and effects can still cause false positives.
- No trained object-detection model or hero-name classifier is included.
- The Accessibility service exposes a tap method and a manual center-screen test button. Detection does not automatically activate taps.

## Important Android behavior
MediaProjection requires the user to approve screen capture each session. Android may stop the projection when the app or system ends the session. Overlay is click-through and does not consume game touch input.
