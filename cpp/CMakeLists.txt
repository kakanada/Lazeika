cmake_minimum_required(VERSION 3.21)
project(myproxy LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB NGHTTP2_SRC third_party/nghttp2-1.64.0/lib/*.c)
add_library(nghttp2 STATIC ${NGHTTP2_SRC})
target_include_directories(nghttp2 PUBLIC third_party/nghttp2-1.64.0/lib/includes)
target_compile_definitions(nghttp2 PUBLIC BUILDING_NGHTTP2 NGHTTP2_STATICLIB)
if(WIN32)
    target_compile_definitions(nghttp2 PRIVATE WIN32)
    target_link_libraries(nghttp2 PUBLIC ws2_32)
endif()

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)
set(CMAKE_AUTORCC ON)
add_executable(myproxy WIN32
    src/crypto.cpp
    src/wire.cpp
    src/h2client.cpp
    src/qtpipe.cpp
    src/desktop.cpp
    src/app.qrc
    src/myproxy.rc)
target_include_directories(myproxy PRIVATE src)
target_link_libraries(myproxy PRIVATE nghttp2 Qt6::Widgets Qt6::Network bcrypt wininet iphlpapi)
if(WIN32)
    target_link_libraries(myproxy PRIVATE ws2_32)
endif()
