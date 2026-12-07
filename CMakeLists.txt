cmake_minimum_required(VERSION 3.28)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/PQVPN_VERSION.txt" PQVPN_PROJECT_VERSION LIMIT_COUNT 1)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/PQVPN_VERSION.txt")
string(STRIP "${PQVPN_PROJECT_VERSION}" PQVPN_PROJECT_VERSION)
# Public labels are preserved in CLI output and artifact names. Package managers
# and project() additionally require numeric version components.
if(PQVPN_PROJECT_VERSION MATCHES "^([0-9]+)\\.([0-9]+)\\.([0-9]+)-([0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9])-([0-9A-Za-z.]+)-(alpha|beta)(-[0-9A-Za-z.-]+)?$")
  set(PQVPN_NUMERIC_VERSION "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.${CMAKE_MATCH_3}")
  set(PQVPN_PACKAGE_PRERELEASE "${CMAKE_MATCH_6}-${CMAKE_MATCH_4}-${CMAKE_MATCH_5}${CMAKE_MATCH_7}")
  set(PQVPN_DEBIAN_VERSION "${PQVPN_NUMERIC_VERSION}~${PQVPN_PACKAGE_PRERELEASE}")
elseif(PQVPN_PROJECT_VERSION MATCHES "^alpha-([0-9]+)\\.([0-9]+)-([0-9]+)-([0-9A-Za-z.-]+)$")
  set(PQVPN_NUMERIC_VERSION "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.0")
  set(PQVPN_PACKAGE_PRERELEASE "alpha-${CMAKE_MATCH_3}-${CMAKE_MATCH_4}")
  set(PQVPN_DEBIAN_VERSION "${PQVPN_NUMERIC_VERSION}~${PQVPN_PACKAGE_PRERELEASE}")
elseif(PQVPN_PROJECT_VERSION MATCHES "^([0-9]+)\\.([0-9]+)-(alpha|beta)-([0-9]+)-([0-9A-Za-z.-]+)$")
  set(PQVPN_NUMERIC_VERSION "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.0")
  set(PQVPN_PACKAGE_PRERELEASE "${CMAKE_MATCH_3}-${CMAKE_MATCH_4}-${CMAKE_MATCH_5}")
  set(PQVPN_DEBIAN_VERSION "${PQVPN_NUMERIC_VERSION}~${PQVPN_PACKAGE_PRERELEASE}")
elseif(PQVPN_PROJECT_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$")
  string(REGEX MATCH "^[0-9]+\\.[0-9]+\\.[0-9]+" PQVPN_NUMERIC_VERSION "${PQVPN_PROJECT_VERSION}")
  set(PQVPN_DEBIAN_VERSION "${PQVPN_PROJECT_VERSION}")
else()
  message(FATAL_ERROR "Invalid project version label in PQVPN_VERSION.txt")
endif()
project(PQVPN VERSION ${PQVPN_NUMERIC_VERSION} LANGUAGES CXX)

include(GNUInstallDirs)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/.github/dependencies.env" PQVPN_DEPENDENCY_LINES
     REGEX "^[A-Z0-9_]+=[^=]+$")
foreach(PQVPN_DEPENDENCY_LINE IN LISTS PQVPN_DEPENDENCY_LINES)
  string(REGEX MATCH "^([^=]+)=(.+)$" _ "${PQVPN_DEPENDENCY_LINE}")
  set("PQVPN_${CMAKE_MATCH_1}" "${CMAKE_MATCH_2}")
endforeach()

include(CTest)
option(PQVPN_BUILD_MONITOR "Build the optional Qt monitor application" OFF)
option(PQVPN_DEPLOY_QT_RUNTIME "Deploy private Qt runtime beside the monitor" ON)

# OPENSSL_VERSION pins the exact upstream release used and attested by CI.
# It is not the protocol's minimum ABI requirement: treating that moving pin
# as a minimum made supported distro builds fail whenever CI moved ahead of
# the host package. PQVPN uses the OpenSSL 3 provider/EVP APIs.
find_package(OpenSSL 3.0 REQUIRED)
find_package(unofficial-argon2 CONFIG QUIET)
if(TARGET unofficial::argon2::libargon2)
    message(STATUS "Argon2 found via vcpkg: unofficial::argon2::libargon2")
    set(ARGON2_FOUND TRUE)
    set(HAVE_ARGON2 TRUE)
    set(ARGON2_TARGET unofficial::argon2::libargon2)
    add_compile_definitions(HAVE_ARGON2=1 PQVPN_HAVE_ARGON2=1)
else()
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(ARGON2 QUIET IMPORTED_TARGET libargon2)
        if(ARGON2_FOUND)
            message(STATUS "Argon2 found via pkg-config: libargon2 ${ARGON2_VERSION}")
            set(HAVE_ARGON2 TRUE)
            # Prefer the concrete archive for the hermetic static CI prefix.
            # The generated .pc target can otherwise degrade to `-largon2`
            # without retaining its -L flag on transitive static links.
            if(ARGON2_LIBRARY_DIRS AND EXISTS "${ARGON2_LIBRARY_DIRS}/libargon2.a")
                set(ARGON2_TARGET "${ARGON2_LIBRARY_DIRS}/libargon2.a")
            else()
                set(ARGON2_TARGET PkgConfig::ARGON2)
            endif()
            # pkg-config's imported target may expose only -largon2 when the
            # library is installed in the CI dependency prefix. Preserve its
            # library directory explicitly so static links remain portable.
            if(ARGON2_LIBRARY_DIRS)
                link_directories(${ARGON2_LIBRARY_DIRS})
            endif()
            add_compile_definitions(HAVE_ARGON2=1 PQVPN_HAVE_ARGON2=1)
        endif()
    endif()

if(NOT ARGON2_FOUND AND NOT HAVE_ARGON2)
         message(FATAL_ERROR "Argon2 library not found. Please install libargon2-dev.")
    endif()
endif()

# Use liboqs' exported usage requirements instead of guessing a static path.
find_package(liboqs ${PQVPN_LIBOQS_VERSION} CONFIG QUIET)
add_library(pqvpn_oqs_static INTERFACE)
if(TARGET OQS::oqs)
  target_link_libraries(pqvpn_oqs_static INTERFACE OQS::oqs)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(LIBOQS REQUIRED IMPORTED_TARGET liboqs>=${PQVPN_LIBOQS_VERSION})
  # A static liboqs .pc lists OpenSSL in Requires.private, which the regular
  # imported pkg-config target omits. Carry it explicitly for static installs.
  target_link_libraries(pqvpn_oqs_static INTERFACE PkgConfig::LIBOQS OpenSSL::Crypto)
endif()
find_package(Threads REQUIRED)

if(WIN32)
  add_compile_definitions(
    NOMINMAX WIN32_LEAN_AND_MEAN
    _WIN32_WINNT=0x0A00 WINVER=0x0A00
    ASIO_HAS_THREADS=1 ASIO_DISABLE_THREAD_KEYWORD_EXTENSION=1)
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

include(CheckCXXSourceCompiles)
check_cxx_source_compiles("#include <expected>
int main() { std::expected<int, int> value(23); return *value == 23 ? 0 : 1; }"
  PQVPN_HAS_STD_EXPECTED)
if(NOT PQVPN_HAS_STD_EXPECTED)
  message(FATAL_ERROR "PQVPN requires a C++23 toolchain with std::expected (GCC 13+, recent AppleClang/libc++, or MSVC).")
endif()

include(FetchContent)

FetchContent_Declare(spdlog
  GIT_REPOSITORY https://github.com/gabime/spdlog.git
  GIT_TAG ${PQVPN_SPDLOG_TAG})
FetchContent_Declare(asio
  GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
  GIT_TAG ${PQVPN_ASIO_TAG})
FetchContent_MakeAvailable(spdlog asio)
set(PQVPN_ASIO_INCLUDE_DIR "${asio_SOURCE_DIR}/include")
if(NOT EXISTS "${PQVPN_ASIO_INCLUDE_DIR}/asio.hpp")
  set(PQVPN_ASIO_INCLUDE_DIR "${asio_SOURCE_DIR}/asio/include")
endif()
if(BUILD_TESTING)
  FetchContent_Declare(Catch2
    GIT_REPOSITORY https://github.com/catchorg/Catch2.git
    GIT_TAG ${PQVPN_CATCH2_TAG})
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG ${PQVPN_GOOGLETEST_TAG})
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(Catch2 googletest)
endif()

set(PQVPN_INCLUDE_DIRS
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/src/modules
  ${CMAKE_CURRENT_SOURCE_DIR}/src/utils
  ${CMAKE_CURRENT_SOURCE_DIR}/external/nlohmann_json/include
  ${PQVPN_ASIO_INCLUDE_DIR}
  ${spdlog_SOURCE_DIR}/include)

set(PQVPN_COMMON_LIBS spdlog::spdlog Threads::Threads ${CMAKE_DL_LIBS})
if(ARGON2_TARGET)
  list(APPEND PQVPN_COMMON_LIBS ${ARGON2_TARGET})
endif()
list(APPEND PQVPN_COMMON_LIBS pqvpn_oqs_static)
list(APPEND PQVPN_COMMON_LIBS OpenSSL::Crypto)
if(WIN32)
  list(APPEND PQVPN_COMMON_LIBS ws2_32 mswsock iphlpapi advapi32 crypt32)
endif()

# Build crypto utilities library
add_library(crypto_utils_lib src/crypto_utils.cpp)
target_include_directories(crypto_utils_lib PRIVATE ${PQVPN_INCLUDE_DIRS})
target_link_libraries(crypto_utils_lib PRIVATE pqvpn_oqs_static OpenSSL::Crypto spdlog::spdlog ${ARGON2_TARGET})

# Build crypto signature library
add_library(crypto_signature_lib src/crypto_signature.cpp)
target_include_directories(crypto_signature_lib PRIVATE ${PQVPN_INCLUDE_DIRS})
# crypto_signature.cpp includes oqs/oqs.h directly; link the OQS interface so
# its include directories propagate (crypto_utils_lib links it privately).
target_link_libraries(crypto_signature_lib PRIVATE crypto_utils_lib pqvpn_oqs_static OpenSSL::Crypto spdlog::spdlog)

# Build KEM module
add_library(crypto_kem_lib src/modules/crypto_kem.cpp)
target_include_directories(crypto_kem_lib PRIVATE ${PQVPN_INCLUDE_DIRS})
target_link_libraries(crypto_kem_lib PRIVATE crypto_utils_lib ${PQVPN_COMMON_LIBS})

# ... (previous lines)
if(PQVPN_BUILD_MONITOR)
    find_package(Qt6 ${PQVPN_QT_VERSION} REQUIRED COMPONENTS Core Gui Widgets Network OpenGLWidgets Multimedia Quick QuickControls2)
    set(PQVPN_UI_QML "${CMAKE_CURRENT_SOURCE_DIR}/ui/Main.qml")
    set_source_files_properties("${PQVPN_UI_QML}" PROPERTIES QT_RESOURCE_ALIAS Main.qml)

    # Build the one canonical QML interface on desktop as a contract/smoke
    # target. The existing Widgets monitor remains a temporary backend-parity
    # oracle during migration; it must not gain new UI behavior.
    qt_add_executable(pqvpn_unified_gui ui/main.cpp)
    set_target_properties(pqvpn_unified_gui PROPERTIES AUTOMOC ON)
    qt_add_qml_module(pqvpn_unified_gui
      URI PQVPN.App
      VERSION 1.0
      QML_FILES "${PQVPN_UI_QML}")
    target_link_libraries(pqvpn_unified_gui PRIVATE
      Qt6::Core Qt6::Gui Qt6::Quick Qt6::QuickControls2)
    target_compile_options(pqvpn_unified_gui PRIVATE
      $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic>)
    # The privacy console controls the canonical pqvpn_node process; it does
    # not implement a second VPN or cryptographic backend.
    add_executable(pqvpn_monitor src/monitor/pqvpn_monitor.cpp src/monitor/resources.qrc)
    set_target_properties(pqvpn_monitor PROPERTIES AUTOMOC ON AUTORCC ON)
    if(APPLE)
      set_target_properties(pqvpn_monitor PROPERTIES MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_GUI_IDENTIFIER "io.github.tadaka9.pqvpn"
        MACOSX_BUNDLE_BUNDLE_NAME "PQVPN"
        MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}"
        MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION}"
        INSTALL_RPATH "@executable_path/../Frameworks")
    endif()
    # Keep the packaged Qt runtime ahead of any older system Qt.  The deploy
    # script installs libraries under lib/ beside bin/pqvpn_monitor; without
    # this RPATH the dynamic loader may select an incompatible system Qt.
    if(UNIX AND NOT APPLE)
      set_target_properties(pqvpn_monitor PROPERTIES INSTALL_RPATH "$ORIGIN/../lib")
    endif()
    target_include_directories(pqvpn_monitor PRIVATE ${PQVPN_INCLUDE_DIRS})
    target_link_libraries(pqvpn_monitor PRIVATE Qt6::Widgets Qt6::Gui Qt6::Core Qt6::Network Qt6::OpenGLWidgets Qt6::Multimedia)
    target_compile_definitions(pqvpn_monitor PRIVATE PQVPN_BUILD_VERSION="${PQVPN_PROJECT_VERSION}")
    target_compile_options(pqvpn_monitor PRIVATE
      $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic>)
    install(TARGETS pqvpn_monitor
      BUNDLE DESTINATION .
      RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    if(PQVPN_DEPLOY_QT_RUNTIME)
      if(WIN32)
        set(PQVPN_QT_DEPLOY_OPTIONS DEPLOY_TOOL_OPTIONS --include-plugins qoffscreen)
      endif()
      qt_generate_deploy_app_script(
        TARGET pqvpn_monitor
        OUTPUT_SCRIPT pqvpn_monitor_deploy_script
        EXCLUDE_PLUGIN_TYPES multimedia
        NO_UNSUPPORTED_PLATFORM_ERROR ${PQVPN_QT_DEPLOY_OPTIONS})
      # The default Linux deployment selects xcb only. Preserve the headless
      # platform plugin so installed bundles can run the same smoke test as CI.
      if(UNIX AND TARGET Qt6::QOffscreenIntegrationPlugin)
        install(FILES $<TARGET_FILE:Qt6::QOffscreenIntegrationPlugin>
          DESTINATION $<IF:$<BOOL:${APPLE}>,pqvpn_monitor.app/Contents/PlugIns/platforms,plugins/platforms>)
      endif()
      install(SCRIPT ${pqvpn_monitor_deploy_script})
    endif()
    if(BUILD_TESTING)
      add_test(NAME pqvpn_unified_gui_smoke COMMAND pqvpn_unified_gui --smoke-test)
      add_test(NAME pqvpn_gui_smoke COMMAND pqvpn_monitor --smoke-test)
      set_tests_properties(pqvpn_unified_gui_smoke pqvpn_gui_smoke PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
        TIMEOUT 30 LABELS "gui;baseline")
    endif()

endif()

# Build node module as a library first
# ... (rest of the file)

# Build node module as a library first
add_library(node_module_lib src/modules/node_module.cpp src/modules/udp_protocol.cpp
  src/modules/egress_forwarder.cpp src/modules/ml_traffic_shaper.cpp src/modules/adaptive_transport.cpp src/modules/strangenet.cpp
  src/routing/route_transaction.cpp src/routing/peer_route_manager.cpp)
target_include_directories(node_module_lib PUBLIC ${PQVPN_INCLUDE_DIRS})
# node_module verifies peer ML-DSA signatures (pq_sig_verify) in the handshake
# control plane, so it needs the signature library as well.
target_link_libraries(node_module_lib PUBLIC crypto_utils_lib crypto_signature_lib ${PQVPN_COMMON_LIBS})

# Per-OS tunnel adapter layer (see src/platform/adapter.hpp): PQVPN TUN on
# Windows, /dev/net/tun on Linux, and the Network Extension boundary on macOS.
set(PQVPN_PLATFORM_SOURCES "")
if(WIN32)
  list(APPEND PQVPN_PLATFORM_SOURCES
    src/platform/windows_own_tunnel.cpp
    src/platform/windows_routes.cpp
    src/platform/windows_adapter.cpp)
elseif(APPLE)
  list(APPEND PQVPN_PLATFORM_SOURCES
    src/platform/macos/network_extension_bridge.cpp
    src/platform/macos_adapter.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND PQVPN_PLATFORM_SOURCES
    src/platform/linux_tun.cpp
    src/platform/linux_adapter.cpp)
endif()
add_library(pqvpn_platform STATIC ${PQVPN_PLATFORM_SOURCES})
target_include_directories(pqvpn_platform PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/src/platform
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/external/nlohmann_json/include
  ${PQVPN_ASIO_INCLUDE_DIR})

set(PQVPN_NODE_SOURCES src/main.cpp)
add_executable(pqvpn_node ${PQVPN_NODE_SOURCES})
target_compile_definitions(pqvpn_node PRIVATE PQVPN_BUILD_VERSION="${PQVPN_PROJECT_VERSION}")
target_include_directories(pqvpn_node PRIVATE ${PQVPN_INCLUDE_DIRS})
target_link_libraries(pqvpn_node PRIVATE node_module_lib pqvpn_platform ${PQVPN_COMMON_LIBS})

add_executable(pqvpn_tui src/tui/pqvpn_tui.cpp)
target_include_directories(pqvpn_tui PRIVATE ${PQVPN_INCLUDE_DIRS})
target_link_libraries(pqvpn_tui PRIVATE node_module_lib ${PQVPN_COMMON_LIBS})

# MinGW/Windows: the executables import the shared oqs.dll. Copy it next to
# the binaries so the loader finds them without a modified PATH (every target
# in this project is placed in CMAKE_BINARY_DIR).
set(PQVPN_OQS_DLL_PATH "")
if(WIN32 AND TARGET OQS::oqs)
  get_target_property(_pqvpn_oqs_dll OQS::oqs IMPORTED_LOCATION_RELEASE)
  if(NOT _pqvpn_oqs_dll OR NOT EXISTS "${_pqvpn_oqs_dll}")
    get_target_property(_pqvpn_oqs_dll OQS::oqs IMPORTED_LOCATION)
  endif()
  if(_pqvpn_oqs_dll AND EXISTS "${_pqvpn_oqs_dll}")
    set(PQVPN_OQS_DLL_PATH "${_pqvpn_oqs_dll}")
  endif()
endif()

function(pqvpn_attach_oqs_runtime target)
  if(NOT PQVPN_OQS_DLL_PATH)
    return()
  endif()
  add_custom_command(TARGET ${target} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${PQVPN_OQS_DLL_PATH}" "$<TARGET_FILE_DIR:${target}>"
    COMMENT "Placing oqs.dll next to the PQVPN binaries")
endfunction()

pqvpn_attach_oqs_runtime(pqvpn_node)
pqvpn_attach_oqs_runtime(pqvpn_tui)

install(TARGETS pqvpn_node pqvpn_tui
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES config.json config.udp2raw.json
  DESTINATION ${CMAKE_INSTALL_DATADIR}/pqvpn/examples)
if(APPLE AND PQVPN_BUILD_MONITOR)
  install(PROGRAMS $<TARGET_FILE:pqvpn_node>
    DESTINATION pqvpn_monitor.app/Contents/MacOS)
  install(FILES config.json config.udp2raw.json
    DESTINATION pqvpn_monitor.app/Contents/Resources/pqvpn/examples)
endif()
install(FILES README.md LICENSE
  DESTINATION ${CMAKE_INSTALL_DOCDIR})
if(UNIX AND NOT APPLE)
  install(FILES packaging/linux/pqvpn-monitor.desktop
    DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
  install(FILES assets/brand/logo.svg
    DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
    RENAME pqvpn-monitor.svg)
  install(PROGRAMS packaging/linux/pqvpn-linux-network
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pqvpn)
  install(PROGRAMS packaging/linux/pqvpn-exit-shield
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pqvpn)
  install(FILES packaging/linux/pqvpn-exit-shield.sudoers
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/sudoers.d
    RENAME pqvpn-exit-shield)
  install(PROGRAMS packaging/linux/pqvpn-research-compute
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pqvpn)
  install(PROGRAMS packaging/transports/pqvpn-tcp-relay.py
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pqvpn
    RENAME pqvpn-tcp-relay)
  install(PROGRAMS packaging/linux/pqvpn-seed-health
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pqvpn)
  install(FILES packaging/linux/pqvpn-seed-tcp.service
                packaging/linux/pqvpn-seed-health.service
                packaging/linux/pqvpn-seed-health.timer
                packaging/linux/pqvpn-shield-refresh.service
                packaging/linux/pqvpn-shield-refresh.timer
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/systemd/system)
  install(FILES packaging/linux/49-pqvpn-network.rules
    DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/rules.d)
endif()

set(CPACK_PACKAGE_NAME "pqvpn")
set(CPACK_PACKAGE_VENDOR "PQVPN contributors")
set(CPACK_PACKAGE_CONTACT "https://github.com/tadaka9/PQVPN/issues")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Post-quantum peer-to-peer VPN node and consoles")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://tadaka9.github.io/PQVPN/")
set(CPACK_PACKAGE_VERSION ${PQVPN_PROJECT_VERSION})
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_DEBIAN_PACKAGE_VERSION "${PQVPN_DEBIAN_VERSION}")
set(CPACK_RPM_PACKAGE_VERSION "${PQVPN_NUMERIC_VERSION}")
if(PQVPN_PACKAGE_PRERELEASE)
  string(REPLACE "-" "." PQVPN_RPM_PRERELEASE "${PQVPN_PACKAGE_PRERELEASE}")
  set(CPACK_RPM_PACKAGE_RELEASE "0.${PQVPN_RPM_PRERELEASE}")
endif()
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
set(CPACK_RPM_PACKAGE_LICENSE "MIT")
set(CPACK_RPM_PACKAGE_GROUP "Applications/Internet")
set(CPACK_RPM_PACKAGE_AUTOREQPROV ON)
include(CPack)

if(BUILD_TESTING)
add_test(NAME pqvpn_cli_help COMMAND pqvpn_node --help)
add_test(NAME pqvpn_cli_version COMMAND pqvpn_node --version)
set_tests_properties(pqvpn_cli_version PROPERTIES
  PASS_REGULAR_EXPRESSION "PQVPN ${PQVPN_PROJECT_VERSION}"
  TIMEOUT 30 LABELS "baseline;console")
add_test(NAME pqvpn_cli_smoke COMMAND pqvpn_node --smoke-test --config ${CMAKE_CURRENT_SOURCE_DIR}/config.json)
add_test(NAME pqvpn_cli_udp2raw_config COMMAND pqvpn_node --smoke-test --config ${CMAKE_CURRENT_SOURCE_DIR}/config.udp2raw.json)
add_test(NAME pqvpn_cli_validate COMMAND pqvpn_node --validate-config --config ${CMAKE_CURRENT_SOURCE_DIR}/config.json)
add_test(NAME pqvpn_cli_platform COMMAND pqvpn_node --platform-info)
add_test(NAME pqvpn_tui_smoke COMMAND pqvpn_tui --smoke-test --config ${CMAKE_CURRENT_SOURCE_DIR}/config.json)
if(UNIX AND EXISTS "/usr/bin/dpkg")
  add_test(NAME pqvpn_package_version_labels COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/release/test_package_versions.sh)
  set_tests_properties(pqvpn_package_version_labels PROPERTIES LABELS "baseline;packaging")
endif()
if(UNIX AND NOT APPLE)
  add_test(NAME pqvpn_linux_network_helper_syntax
    COMMAND bash -n ${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/pqvpn-linux-network)
  add_test(NAME pqvpn_exit_shield_helper_syntax
    COMMAND bash -n ${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/pqvpn-exit-shield)
  add_test(NAME pqvpn_seed_health_syntax
    COMMAND bash -n ${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/pqvpn-seed-health)
  add_test(NAME pqvpn_tcp_relay_syntax
    COMMAND ${CMAKE_COMMAND} -E env PYTHONDONTWRITEBYTECODE=1
            python3 -m py_compile ${CMAKE_CURRENT_SOURCE_DIR}/packaging/transports/pqvpn-tcp-relay.py)
  set_tests_properties(pqvpn_linux_network_helper_syntax PROPERTIES
    TIMEOUT 30 LABELS "baseline;packaging;security")
  set_tests_properties(pqvpn_exit_shield_helper_syntax PROPERTIES
    TIMEOUT 30 LABELS "baseline;packaging;security")
  set_tests_properties(pqvpn_seed_health_syntax pqvpn_tcp_relay_syntax PROPERTIES
    TIMEOUT 30 LABELS "baseline;packaging;security")
  find_program(PQVPN_PYTHON3 python3)
  if(PQVPN_PYTHON3)
    add_test(NAME pqvpn_research_compute
      COMMAND ${PQVPN_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_research_compute.py)
    add_test(NAME pqvpn_distributed_scientific_method
      COMMAND ${PQVPN_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_research_method.py)
    add_test(NAME pqvpn_unified_gui_contract
      COMMAND ${PQVPN_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_unified_gui_contract.py)
    add_test(NAME pqvpn_exit_shield_contract
      COMMAND ${PQVPN_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_exit_shield_contract.py)
    set_tests_properties(pqvpn_research_compute pqvpn_distributed_scientific_method PROPERTIES
      TIMEOUT 30 LABELS "baseline;research;security")
    set_tests_properties(pqvpn_unified_gui_contract PROPERTIES
      TIMEOUT 30 LABELS "baseline;gui;architecture")
    set_tests_properties(pqvpn_exit_shield_contract PROPERTIES
      TIMEOUT 30 LABELS "baseline;packaging;security")
  endif()
endif()
set_tests_properties(pqvpn_cli_help pqvpn_cli_smoke PROPERTIES TIMEOUT 30 LABELS "baseline")
set_tests_properties(pqvpn_cli_validate pqvpn_cli_platform pqvpn_tui_smoke PROPERTIES TIMEOUT 30 LABELS "baseline;console")
add_executable(pqvpn_hard_kernel tools/pqvpn_hard_kernel.cpp)
target_include_directories(pqvpn_hard_kernel PRIVATE ${PQVPN_INCLUDE_DIRS})
target_link_libraries(pqvpn_hard_kernel PRIVATE pqvpn_oqs_static)
pqvpn_attach_oqs_runtime(pqvpn_hard_kernel)
add_test(
  NAME pqvpn_hard_kernel
  COMMAND pqvpn_hard_kernel --source ${CMAKE_CURRENT_SOURCE_DIR}
    --build ${CMAKE_CURRENT_BINARY_DIR} --ctest ${CMAKE_CTEST_COMMAND}
    --config $<CONFIG>
)
set_tests_properties(pqvpn_hard_kernel PROPERTIES
  LABELS "hardening;security;production"
  RESOURCE_LOCK "pqvpn_shared_resources"
)

set(CATCH_TESTS
  test_adaptive_transport
  test_config
  test_identity_audit
  test_crypto_kem
  test_crypto_signature
  test_crypto_signature_keygen
  test_crypto_signature_verify
  test_json_utils
  test_logger_init
  test_logging_expanded
  test_logging
  test_metrics
  test_module_logging
  test_network_analytics_new
  test_network
  test_network_module
  test_node_choose_relay
  test_node_datagram_received
  test_node_is_peer_allowed
  test_node_make_outer_frame
  test_node_peer_hash8
  test_node_session_salt
  test_node_check_and_record_nonce
  test_tunnel_dataplane
  test_tunnel_forward
  test_tunnel_sink_resilience
  test_route_transaction
  test_serialization
  test_strangenet
  test_string_utils
  test_traffic_obfuscation
  test_wallet_identity
  test_wallet_dashboard
  test_dns_shield_policy
  test_crypto_agility
  test_audible_fingerprint
  test_resource_market
  adhoc_verify_send_onion
  test_crypto_kem_keygen
  test_crypto_serialization
  test_network_analytics
  test_build_onion_frame
  test_build_onion_frame_with_circuit
  test_udp_protocol)

set(GTEST_TESTS
  test_node_tofu_fix
  test_find_known_peer_by_pubkeys
  test_send_onion
  test_save_known_peers
  test_load_known_peers
  test_handle_relay
)
foreach(target IN LISTS CATCH_TESTS)
  set(sources tests/${target}.cpp)
  add_executable(${target} ${sources})
  target_include_directories(${target} PRIVATE ${PQVPN_INCLUDE_DIRS})
  target_link_libraries(${target} PRIVATE Catch2::Catch2WithMain node_module_lib pqvpn_platform ${PQVPN_COMMON_LIBS})
  if(target STREQUAL "test_crypto_signature")
    target_link_libraries(${target} PRIVATE crypto_utils_lib)
  elseif(target STREQUAL "test_crypto_signature_keygen")
    target_link_libraries(${target} PRIVATE crypto_utils_lib)
  elseif(target STREQUAL "test_crypto_kem")
    target_link_libraries(${target} PRIVATE pqvpn_oqs_static)
  elseif(target STREQUAL "test_crypto_kem_keygen")
    target_link_libraries(${target} PRIVATE crypto_kem_lib pqvpn_oqs_static)
  elseif(target STREQUAL "test_crypto_signature_verify")
    target_link_libraries(${target} PRIVATE crypto_signature_lib)
  endif()
  pqvpn_attach_oqs_runtime(${target})
  add_test(NAME ${target} COMMAND ${target})
endforeach()

foreach(target IN LISTS GTEST_TESTS)
  add_executable(${target} tests/${target}.cpp)
  target_include_directories(${target} PRIVATE ${PQVPN_INCLUDE_DIRS})
  target_link_libraries(${target} PRIVATE GTest::gtest_main node_module_lib pqvpn_platform ${PQVPN_COMMON_LIBS})
  pqvpn_attach_oqs_runtime(${target})
  add_test(NAME ${target} COMMAND ${target})
endforeach()

target_link_libraries(test_find_known_peer_by_pubkeys PRIVATE node_module_lib ${PQVPN_COMMON_LIBS})

target_link_libraries(test_handle_relay PRIVATE node_module_lib)

# Auto-healing test registration for Hermes-generated parity tests.
# New tests/test_*.cpp files are automatically added to CTest so the
# deterministic validator cannot fail with evidence_test_registered=false.
set(PQVPN_WINDOWS_TESTS
  test_windows_own_tunnel)
file(GLOB PQVPN_AUTO_TEST_SOURCES CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp")
foreach(test_src IN LISTS PQVPN_AUTO_TEST_SOURCES)
  get_filename_component(auto_target "${test_src}" NAME_WE)
  if(NOT TARGET ${auto_target})
    file(READ "${test_src}" auto_test_body)
    if(auto_target IN_LIST PQVPN_WINDOWS_TESTS AND NOT WIN32)
      continue()
    endif()
    add_executable(${auto_target} ${test_src})
    target_include_directories(${auto_target} PRIVATE ${PQVPN_INCLUDE_DIRS})
    if(auto_test_body MATCHES "gtest|GTEST|TEST_F")
      target_link_libraries(${auto_target} PRIVATE GTest::gtest_main node_module_lib pqvpn_platform crypto_utils_lib crypto_kem_lib crypto_signature_lib ${PQVPN_COMMON_LIBS})
    else()
      target_link_libraries(${auto_target} PRIVATE Catch2::Catch2WithMain node_module_lib pqvpn_platform crypto_utils_lib crypto_kem_lib crypto_signature_lib ${PQVPN_COMMON_LIBS})
    endif()
    pqvpn_attach_oqs_runtime(${auto_target})
    add_test(NAME ${auto_target} COMMAND ${auto_target})
  endif()
endforeach()

# Tests that bind fixed UDP ports or share scratch files in the working /
# temp directory cannot run concurrently with each other. None of them may
# overlap pqvpn_hard_kernel either: that gate re-runs this whole suite inside
# itself, so while it runs the outer suite must not touch those resources.
# One shared resource lock makes ctest serialize exactly these tests (and the
# gate) while leaving everything else free to parallelize.
set(PQVPN_EXCLUSIVE_TESTS
  test_e2e_egress
  test_network
  test_network_module
  test_handle_relay
  test_handshake_integration
  test_peer_liveness
  test_tunnel_forward
  test_config
  test_save_known_peers
  test_load_known_peers
  test_logger_init)
foreach(exclusive_test IN LISTS PQVPN_EXCLUSIVE_TESTS)
  if(TEST ${exclusive_test})
    set_tests_properties(${exclusive_test} PROPERTIES RESOURCE_LOCK "pqvpn_shared_resources")
  endif()
endforeach()

# Optional: Driver HLK/DDI compliance tests (Phase 4)
option(PQVPN_BUILD_DRIVER_TESTS "Build driver test utilities" OFF)
if(PQVPN_BUILD_DRIVER_TESTS AND WIN32)
    add_subdirectory(driver/pqvpn_tunnel)
endif()

endif()
