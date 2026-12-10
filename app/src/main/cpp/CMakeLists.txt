cmake_minimum_required(VERSION 3.22.1)
project(toker_vision)

find_package(OpenCV REQUIRED COMPONENTS core imgproc)

add_library(native-lib SHARED native-lib.cpp)
target_include_directories(native-lib PRIVATE ${OpenCV_INCLUDE_DIRS})
target_link_libraries(native-lib ${OpenCV_LIBS} android log)
