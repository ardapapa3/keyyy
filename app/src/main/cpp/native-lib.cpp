// C++17 / Android NDK / OpenCV. Detect elongated red health-bar candidates.
#include <jni.h>
#include <opencv2/core.hpp>
#include <opencv2/imgproc.hpp>
#include <vector>
#include <algorithm>

extern "C"
JNIEXPORT jfloatArray JNICALL
Java_com_ollie_esp_NativeBridge_detectHealthBars(
    JNIEnv* env, jclass, jbyteArray rgba, jint width, jint height, jint row_stride) {

    if (rgba == nullptr || width <= 0 || height <= 0 || row_stride < width * 4) {
        return env->NewFloatArray(0);
    }

    jbyte* bytes = env->GetByteArrayElements(rgba, nullptr);
    if (bytes == nullptr) return env->NewFloatArray(0);

    cv::Mat rgba_view(height, width, CV_8UC4, bytes, static_cast<size_t>(row_stride));
    cv::Mat rgb, hsv, low_red, high_red, mask, horizontal_kernel;
    cv::cvtColor(rgba_view, rgb, cv::COLOR_RGBA2RGB);
    cv::cvtColor(rgb, hsv, cv::COLOR_RGB2HSV);

    cv::inRange(hsv, cv::Scalar(0, 105, 75), cv::Scalar(12, 255, 255), low_red);
    cv::inRange(hsv, cv::Scalar(168, 105, 75), cv::Scalar(180, 255, 255), high_red);
    cv::bitwise_or(low_red, high_red, mask);

    // Join fragmented health-bar pixels while suppressing isolated red UI marks.
    horizontal_kernel = cv::getStructuringElement(cv::MORPH_RECT, cv::Size(13, 3));
    cv::morphologyEx(mask, mask, cv::MORPH_CLOSE, horizontal_kernel);
    cv::morphologyEx(mask, mask, cv::MORPH_OPEN,
        cv::getStructuringElement(cv::MORPH_RECT, cv::Size(3, 2)));

    std::vector<std::vector<cv::Point>> contours;
    cv::findContours(mask, contours, cv::RETR_EXTERNAL, cv::CHAIN_APPROX_SIMPLE);

    std::vector<cv::Rect> candidates;
    for (const auto& contour : contours) {
        cv::Rect r = cv::boundingRect(contour);
        const double area = cv::contourArea(contour);
        const double aspect = static_cast<double>(r.width) / std::max(1, r.height);

        // Ignore top status/minimap region and tiny red UI fragments.
        if (r.y < static_cast<int>(height * 0.10)) continue;
        if (area < 400.0 || area > 30000.0) continue;
        // MLBB health bars are unusually wide; accept 2:1–10:1 to retain real bars.
        if (aspect < 2.0 || aspect > 10.0) continue;
        if (r.width < width * 0.035 || r.height < 5 || r.height > height * 0.06) continue;

        bool overlaps = false;
        for (const auto& prior : candidates) {
            cv::Rect expanded(prior.x - 4, prior.y - 3, prior.width + 8, prior.height + 6);
            if ((expanded & r).area() > 0) { overlaps = true; break; }
        }
        if (!overlaps) candidates.push_back(r);
    }

    std::vector<float> output;
    output.reserve(candidates.size() * 4);
    for (const auto& r : candidates) {
        output.push_back(static_cast<float>(r.x));
        output.push_back(static_cast<float>(r.y));
        output.push_back(static_cast<float>(r.width));
        output.push_back(static_cast<float>(r.height));
    }

    env->ReleaseByteArrayElements(rgba, bytes, JNI_ABORT);
    jfloatArray result = env->NewFloatArray(static_cast<jsize>(output.size()));
    if (result != nullptr && !output.empty()) {
        env->SetFloatArrayRegion(result, 0, static_cast<jsize>(output.size()), output.data());
    }
    return result;
}
