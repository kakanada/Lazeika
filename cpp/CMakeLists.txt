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
    src/client_log.cpp
    src/client_settings.cpp
    src/client_chains.cpp
    src/client_sysproxy.cpp
    src/client_tun.cpp
    src/client_mask.cpp
    src/client_api.cpp
    src/client_flows.cpp
    src/client_ui.cpp
    src/client_version.cpp
    src/desktop.cpp
    src/app.qrc
    src/myproxy.rc)
set(APP_VERSION_H ${CMAKE_CURRENT_BINARY_DIR}/app_version.h)
add_custom_target(bump_app_version
  COMMAND ${CMAKE_COMMAND} -DFILE=${CMAKE_CURRENT_SOURCE_DIR}/src/app_build.txt -DOUT=${APP_VERSION_H} -P ${CMAKE_CURRENT_SOURCE_DIR}/bump_version.cmake
  BYPRODUCTS ${APP_VERSION_H}
  VERBATIM)
add_dependencies(myproxy bump_app_version)
target_include_directories(myproxy PRIVATE src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(myproxy PRIVATE nghttp2 Qt6::Widgets Qt6::Network bcrypt wininet iphlpapi)
if(WIN32)
    target_link_libraries(myproxy PRIVATE ws2_32)
endif()

# Фундамент TUN-режима: отдельный exe myproxy-tun.exe со своей точкой входа
# (установка/удаление службы, служба LazeykaTun, транспорт IP-пакетов через
# named pipe). Без Qt: только Win32/STL, поэтому целевая платформа — Windows.
if(WIN32)
    # lwIP 2.2.0 (BSD-подобная лицензия) — userspace TCP/IP-стек TUN-режима.
    # Вендорен в third_party/lwip; см. lwipopts.h и patches/0001-any-dest.patch.
    file(GLOB LWIP_CORE_SRC
        third_party/lwip/src/core/*.c
        third_party/lwip/src/core/ipv4/*.c)
    add_library(lwip STATIC ${LWIP_CORE_SRC})
    set_target_properties(lwip PROPERTIES C_STANDARD 99)
    target_include_directories(lwip PUBLIC
        third_party/lwip/src/include
        third_party/lwip)

    # Стек TUN-режима: tun_stack.cpp + lwIP прямо в myproxy.exe.
    target_sources(myproxy PRIVATE src/tun_stack.cpp)
    target_include_directories(myproxy PRIVATE
        third_party/lwip/src/include
        third_party/lwip)
    target_link_libraries(myproxy PRIVATE lwip)

    # Клиентское API службы (lazeyka_tun::Client, QueryStatus) живёт в
    # tun_helper.cpp — там же точка входа myproxy-tun.exe. Чтобы myproxy.exe
    # мог говорить со службой, собираем этот же файл ещё раз объектной
    # библиотекой, переименовав main: второй точки входа в GUI-приложении быть
    # не должно. Сам myproxy-tun.exe собирается ниже как раньше.
    add_library(lazeyka_tun_client OBJECT src/tun_helper.cpp)
    target_include_directories(lazeyka_tun_client PRIVATE
        src third_party/wintun/include)
    target_compile_definitions(lazeyka_tun_client PRIVATE
        UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00
        main=lazeyka_tun_helper_main_unused)
    target_sources(myproxy PRIVATE $<TARGET_OBJECTS:lazeyka_tun_client>)
    target_link_libraries(myproxy PRIVATE advapi32 shell32 ole32 setupapi)

    add_executable(myproxy-tun src/tun_helper.cpp)
    set_target_properties(myproxy-tun PROPERTIES OUTPUT_NAME "myproxy-tun")
    target_include_directories(myproxy-tun PRIVATE src third_party/wintun/include)
    target_compile_definitions(myproxy-tun PRIVATE
        UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
    target_link_libraries(myproxy-tun PRIVATE
        advapi32 iphlpapi ws2_32 shell32 ole32 setupapi)
    # Рядом с exe в сборочном каталоге — wintun.dll, чтобы --selftest-internal
    # и локальный запуск работали без установки.
    add_custom_command(TARGET myproxy-tun POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wintun/amd64/wintun.dll
            $<TARGET_FILE_DIR:myproxy-tun>/wintun.dll
        VERBATIM)
endif()
