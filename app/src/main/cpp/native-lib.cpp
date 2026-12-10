// C++17 / Android NDK / OpenCV: RGBA screen-frame red-region detector.
#include <jni.h>
#include <opencv2/core.hpp>
#include <opencv2/imgproc.hpp>
#include <vector>
#include <algorithm>

extern "C"
JNIEXPORT jfloatArray JNICALL
Java_com_toker_vision_ScreenCaptureService_detectRedRegions(
    JNIEnv* env, jclass, jbyteArray rgba, jint width, jint height, jint row_stride) {

    if (!rgba || width <= 0 || height <= 0 || row_stride < width * 4) {
        return env->NewFloatArray(0);
    }

    const jsize length = env->GetArrayLength(rgba);
    jbyte* raw = env->GetByteArrayElements(rgba, nullptr);
    if (!raw) return env->NewFloatArray(0);

    cv::Mat source(height, width, CV_8UC4, raw, static_cast<size_t>(row_stride));
    cv::Mat hsv, mask_a, mask_b, mask, kernel;
    cv::cvtColor(source, hsv, cv::COLOR_RGBA2RGB);
    cv::cvtColor(hsv, hsv, cv::COLOR_RGB2HSV);
    cv::inRange(hsv, cv::Scalar(0, 100, 70), cv::Scalar(12, 255, 255), mask_a);
    cv::inRange(hsv, cv::Scalar(168, 100, 70), cv::Scalar(180, 255, 255), mask_b);
    cv::bitwise_or(mask_a, mask_b, mask);
    kernel = cv::getStructuringElement(cv::MORPH_RECT, cv::Size(3, 3));
    cv::morphologyEx(mask, mask, cv::MORPH_OPEN, kernel);
    cv::morphologyEx(mask, mask, cv::MORPH_CLOSE, kernel);

    std::vector<std::vector<cv::Point>> contours;
    cv::findContours(mask, contours, cv::RETR_EXTERNAL, cv::CHAIN_APPROX_SIMPLE);
    std::vector<float> output;
    for (const auto& contour : contours) {
        const cv::Rect box = cv::boundingRect(contour);
        const double area = cv::contourArea(contour);
        if (area < 90.0 || box.width < 5 || box.height < 3) continue;
        output.push_back(static_cast<float>(box.x));
        output.push_back(static_cast<float>(box.y));
        output.push_back(static_cast<float>(box.width));
        output.push_back(static_cast<float>(box.height));
    }
    env->ReleaseByteArrayElements(rgba, raw, JNI_ABORT);
    jfloatArray result = env->NewFloatArray(static_cast<jsize>(output.size()));
    if (result && !output.empty()) env->SetFloatArrayRegion(result, 0, static_cast<jsize>(output.size()), output.data());
    return result;
}
