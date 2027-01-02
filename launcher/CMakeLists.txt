# psvita-native desktop launcher: Qt 6 Quick (LGPL-3.0 modules, linked dynamically).
# A management front end over scripts/session.py. It links no hardware or AOT code,
# so it builds from the project root (PSVITA_NATIVE_LAUNCHER) or on its own:
#   cmake -S launcher -B build/launcher -G Ninja -DCMAKE_PREFIX_PATH=<Qt 6 prefix>
# Qt modules: Core, Gui, Network, Qml, Quick, QuickControls2 (Basic style), Svg; the WebP
# image-format plugin, when present, decodes the project banner.
cmake_minimum_required(VERSION 3.24)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(psvita-native-launcher LANGUAGES CXX)
  find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
  execute_process(COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/compute_version.py" --current
    OUTPUT_VARIABLE PSVITA_NATIVE_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
  set(PSVITA_NATIVE_LAUNCHER ON)
  enable_testing()
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(LAUNCHER_QT_COMPONENTS Core Gui Network Qml Quick QuickControls2 Svg)
if(PSVITA_NATIVE_LAUNCHER STREQUAL "ON")
  find_package(Qt6 6.4 REQUIRED COMPONENTS ${LAUNCHER_QT_COMPONENTS})
else()
  find_package(Qt6 6.4 QUIET COMPONENTS ${LAUNCHER_QT_COMPONENTS})
  if(NOT Qt6_FOUND)
    message(STATUS "psvita-native launcher: Qt 6.4+ not found, skipped. Set CMAKE_PREFIX_PATH to a Qt 6 "
                   "installation, or -DPSVITA_NATIVE_LAUNCHER=ON to require it.")
    return()
  endif()
endif()
message(STATUS "psvita-native launcher: Qt ${Qt6_VERSION}")
set(PSVITA_NATIVE_LAUNCHER_QT_VERSION "${Qt6_VERSION}" CACHE INTERNAL "Qt used to build the launcher")
find_package(Python3 3.11 COMPONENTS Interpreter)
get_filename_component(LAUNCHER_PROJECT_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)

qt_add_executable(psvita-native WIN32 MACOSX_BUNDLE
  src/main.cpp
  src/launcher.cpp src/launcher.hpp
  src/console.cpp src/console.hpp
  src/entry.cpp src/entry.hpp
  src/entry_model.cpp src/entry_model.hpp
  src/log_model.hpp
  src/host.cpp src/host.hpp
  src/icon_provider.cpp src/icon_provider.hpp
  src/automation.cpp src/automation.hpp
  src/translation.hpp)
set_target_properties(psvita-native PROPERTIES
  AUTOMOC ON
  OUTPUT_NAME psvita-native
  MACOSX_BUNDLE_GUI_IDENTIFIER io.github.fabegalo.psvitanative
  MACOSX_BUNDLE_BUNDLE_NAME psvita-native)
target_compile_definitions(psvita-native PRIVATE
  LAUNCHER_VERSION="${PSVITA_NATIVE_VERSION}"
  LAUNCHER_PROJECT_ROOT="${LAUNCHER_PROJECT_ROOT}")
target_include_directories(psvita-native PRIVATE src)
target_link_libraries(psvita-native PRIVATE Qt6::Core Qt6::Gui Qt6::Network Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::Svg)
if(MSVC)
  target_compile_options(psvita-native PRIVATE /W4 /permissive- /utf-8 /Zc:__cplusplus)
else()
  target_compile_options(psvita-native PRIVATE -Wall -Wextra)
endif()

if(QT_KNOWN_POLICY_QTP0004)
  qt_policy(SET QTP0004 NEW) # a qmldir for the qml/ folder too
endif()
set_source_files_properties(qml/Theme.qml PROPERTIES QT_QML_SINGLETON_TYPE TRUE)
qt_add_qml_module(psvita-native
  URI NativeLauncher
  VERSION 1.0
  RESOURCE_PREFIX /qt/qml
  QML_FILES
    qml/Main.qml qml/Theme.qml qml/Icon.qml qml/HintToolTip.qml qml/AppButton.qml
    qml/IconButton.qml qml/Card.qml qml/Badge.qml qml/StatusBadge.qml qml/NavItem.qml
    qml/Sidebar.qml qml/PageHeader.qml qml/SectionTitle.qml qml/EmptyState.qml
    qml/SearchField.qml qml/ChipGroup.qml qml/InfoRow.qml qml/SettingRow.qml
    qml/AppSwitch.qml qml/AppComboBox.qml qml/AppScrollBar.qml qml/Spinner.qml
    qml/ProgressLine.qml qml/BrandMark.qml qml/CoverArt.qml qml/GameCard.qml
    qml/GameRow.qml qml/Toasts.qml qml/DropOverlay.qml
    qml/ConfirmDialog.qml qml/JobDock.qml qml/HomePage.qml qml/LibraryPage.qml
    qml/GameDetails.qml qml/ConsolePage.qml qml/SetupCard.qml qml/SettingsPage.qml qml/AboutPage.qml
    qml/SavesPage.qml qml/ControlsPage.qml qml/VideoPage.qml
    qml/DiagnosticsPage.qml)

set_source_files_properties("${LAUNCHER_PROJECT_ROOT}/docs/assets/psvita-native-banner.webp"
  PROPERTIES QT_RESOURCE_ALIAS banner.webp)
set_source_files_properties(assets/app-icon.svg PROPERTIES QT_RESOURCE_ALIAS app-icon.svg)
qt_add_resources(psvita-native launcher_assets PREFIX /assets
  FILES "${LAUNCHER_PROJECT_ROOT}/docs/assets/psvita-native-banner.webp" assets/app-icon.svg)
qt_add_resources(psvita-native launcher_i18n PREFIX /i18n BASE i18n FILES i18n/pt_BR.json)

# Windows: embed the executable icon and copy the Qt runtime next to the executable
# so it starts from Explorer.
if(WIN32)
  target_sources(psvita-native PRIVATE assets/app-icon.rc)
  option(PSVITA_NATIVE_LAUNCHER_DEPLOY "Copy the Qt runtime next to psvita-native.exe" ON)
  find_program(LAUNCHER_WINDEPLOYQT windeployqt HINTS "${QT6_INSTALL_PREFIX}/bin" "${Qt6_DIR}/../../../bin")
  if(PSVITA_NATIVE_LAUNCHER_DEPLOY AND LAUNCHER_WINDEPLOYQT)
    add_custom_command(TARGET psvita-native POST_BUILD
      COMMAND "${CMAKE_COMMAND}" -DWINDEPLOYQT=${LAUNCHER_WINDEPLOYQT} -DQML_DIR=${CMAKE_CURRENT_SOURCE_DIR}/qml
              -DTARGET=$<TARGET_FILE:psvita-native> -P "${CMAKE_CURRENT_SOURCE_DIR}/deploy.cmake"
      VERBATIM)
  endif()
endif()

# Scripted runs of the real window on the offscreen platform, against synthetic
# content generated at test time (no game, firmware or key is used or shipped).
if(Python3_FOUND)
  set(LAUNCHER_TEST_DIR "${CMAKE_CURRENT_BINARY_DIR}/launcher-test")
  set(LAUNCHER_TEST_RUN psvita-native --automate --data-dir "${LAUNCHER_TEST_DIR}/data" --root "${LAUNCHER_PROJECT_ROOT}"
    --python "${Python3_EXECUTABLE}" --expect-entries 5 --expect-ready 1)
  add_test(NAME launcher-fixtures COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/make_fixtures.py" "${LAUNCHER_TEST_DIR}")
  add_test(NAME launcher-ui-import COMMAND ${LAUNCHER_TEST_RUN}
    --import "${LAUNCHER_TEST_DIR}/content" --import "${LAUNCHER_TEST_DIR}/local/ux0/app")
  add_test(NAME launcher-ui-restore COMMAND ${LAUNCHER_TEST_RUN})
  set_tests_properties(launcher-fixtures PROPERTIES FIXTURES_SETUP launcher_content)
  set_tests_properties(launcher-ui-import PROPERTIES FIXTURES_REQUIRED launcher_content FIXTURES_SETUP launcher_library
    PASS_REGULAR_EXPRESSION "automation: passed" FAIL_REGULAR_EXPRESSION "automation: FAIL")
  set_tests_properties(launcher-ui-restore PROPERTIES FIXTURES_REQUIRED "launcher_content;launcher_library"
    PASS_REGULAR_EXPRESSION "automation: loaded 5 games.*automation: passed" FAIL_REGULAR_EXPRESSION "automation: FAIL")
  # The CLI data of the UI tests stays inside the test directory.
  set(LAUNCHER_TEST_ENV "QT_QPA_PLATFORM=offscreen" "QT_QUICK_BACKEND=software" "PSVN_LOCAL=${LAUNCHER_TEST_DIR}/local")
  if(WIN32)
    get_target_property(LAUNCHER_QT_CORE Qt6::Core IMPORTED_LOCATION_RELEASE)
    if(NOT LAUNCHER_QT_CORE)
      get_target_property(LAUNCHER_QT_CORE Qt6::Core LOCATION)
    endif()
    get_filename_component(LAUNCHER_QT_BIN "${LAUNCHER_QT_CORE}" DIRECTORY)
    get_filename_component(LAUNCHER_QT_PREFIX "${LAUNCHER_QT_BIN}" DIRECTORY)
    list(APPEND LAUNCHER_TEST_ENV "QT_QPA_PLATFORM_PLUGIN_PATH=${LAUNCHER_QT_PREFIX}/plugins/platforms"
      "QT_QPA_FONTDIR=$ENV{WINDIR}/Fonts")
    set_tests_properties(launcher-ui-import launcher-ui-restore PROPERTIES
      ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${LAUNCHER_QT_BIN}")
  endif()
  set_tests_properties(launcher-ui-import launcher-ui-restore PROPERTIES ENVIRONMENT "${LAUNCHER_TEST_ENV}" TIMEOUT 180)
endif()
