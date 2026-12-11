cmake_minimum_required(VERSION 3.22.1)
project(ollie_esp)

set(OpenCV_DIR "${CMAKE_CURRENT_LIST_DIR}/../opencv/sdk/native/jni")
find_package(OpenCV REQUIRED)

add_library(native-lib SHARED src/main/cpp/native-lib.cpp)
target_include_directories(native-lib PRIVATE ${OpenCV_INCLUDE_DIRS})
find_library(log-lib log)
target_link_libraries(native-lib ${OpenCV_LIBS} ${log-lib} android)
