# Toker Vision — Android / Kotlin / NDK / OpenCV

## Gereksinimler
- Android Studio (JDK 17)
- Android SDK Platform 35, Build Tools ve NDK
- CMake 3.22.1
- OpenCV Android SDK (4.x)

## OpenCV modülünü ekleme
1. OpenCV'nin Android SDK paketini indirip aç.
2. Paketin içindeki `sdk/java` klasörünü bu projenin köküne `opencv` adıyla kopyala.
   Sonuç: `TokerVision/opencv/build.gradle` ve `TokerVision/opencv/native/jni/` bulunmalı.
3. OpenCV SDK'nın `sdk/java/build.gradle` dosyasındaki Android Gradle Plugin sürüm uyuşmazlığı çıkarsa yalnızca `plugins`/`buildscript` sürüm tanımını kaldır; modülün `com.android.library` eklentisiyle derlendiğinden emin ol.
4. Android Studio'da kök klasörü aç ve Gradle Sync yap.
5. SDK Manager'dan NDK (Side by side) ve CMake 3.22.1 kurulu olsun.
6. `Build > Build Bundle(s) / APK(s) > Build APK(s)` seç.

`settings.gradle.kts` içindeki `:opencv` modülü, kopyaladığın SDK modülünü kullanır. CMake, OpenCV native başlık ve kütüphanelerini `opencv/native/jni` altında arar.

## Çalıştırma
1. Uygulamayı telefona yükle.
2. Overlay izni ver ve overlay servisini başlat.
3. Accessibility ayarlarından Toker Vision servisini etkinleştir.
4. Ekran yakalama iznini ver.

## Teknik notlar
- Yakalama `ImageReader` üzerinde RGBA_8888 kullanır; her kare JNI'ye aktarılır.
- JNI fonksiyonu kırmızı HSV bölgelerini bulur ve `x,y,w,h` dizisi döndürür.
- Overlay ekranla aynı boyutta, dokunmaları tüketmeyen bir penceredir.
- Test dokunuşu yalnızca kullanıcı butona bastığında ekran merkezine gönderilir.
- Tespit filtresi genel kırmızı renk alanlarını işaretler; oyun nesnesi/karakter tanıma modeli değildir.
- Android 13+ bildirim izni kapalı olsa bile foreground service davranışı üretici sürümüne göre değişebilir.
