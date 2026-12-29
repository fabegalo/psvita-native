cmake_minimum_required(VERSION 3.24)
project(psvita_native LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
execute_process(COMMAND ${Python3_EXECUTABLE} tests/test_repository.py
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} RESULT_VARIABLE integrity_result)
if(NOT integrity_result EQUAL 0)
  message(FATAL_ERROR "Repository/dependency integrity check failed")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS deps.lock.json
  third_party/vitarecomp/decode.c third_party/vitarecomp/decode.h)
file(GLOB atrac9_sources CONFIGURE_DEPENDS third_party/libatrac9/*.c)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${atrac9_sources})
# Games link the runtime archive alone, so it also holds these decoders, which are built with their own options.
find_package(Threads REQUIRED)
set(openh264 ${CMAKE_SOURCE_DIR}/third_party/openh264/codec)
file(GLOB openh264_sources CONFIGURE_DEPENDS ${openh264}/common/src/*.cpp ${openh264}/decoder/core/src/*.cpp ${openh264}/decoder/plus/src/*.cpp)
add_library(openh264_objects OBJECT ${openh264_sources})
target_include_directories(openh264_objects PRIVATE ${openh264}/api/wels ${openh264}/common/inc ${openh264}/decoder/core/inc ${openh264}/decoder/plus/inc)
set(libxaac ${CMAKE_SOURCE_DIR}/third_party/libxaac)
file(GLOB_RECURSE libxaac_sources CONFIGURE_DEPENDS ${libxaac}/*.c)
add_library(libxaac_objects OBJECT ${libxaac_sources})
target_include_directories(libxaac_objects PRIVATE ${libxaac}/decoder ${libxaac}/decoder/drc_src ${libxaac}/common)
if(MSVC)
  target_compile_options(openh264_objects PRIVATE /w)
  target_compile_options(libxaac_objects PRIVATE /w)
else()
  target_compile_options(openh264_objects PRIVATE -w)
  target_compile_options(libxaac_objects PRIVATE -w)
endif()
add_library(vita_decode STATIC third_party/vitarecomp/decode.c)
target_include_directories(vita_decode PUBLIC third_party/vitarecomp)
# MSVC emits the table of usse.hpp in every unit that includes it, so the translator needs its stop function.
add_executable(psvn-aot tools/aot.cpp src/usse.cpp)
target_include_directories(psvn-aot PRIVATE include)
target_link_libraries(psvn-aot PRIVATE vita_decode)
add_library(psvn_runtime STATIC src/runtime.cpp src/host.cpp src/storage.cpp src/fp.cpp src/gxm.cpp src/gxm_program.cpp src/gxm_patcher.cpp src/gxm_render.cpp src/gxm_vulkan.cpp src/usse.cpp
  src/audiodec.cpp src/ngs.cpp src/at9_decoder.c src/aac_decoder.c ${atrac9_sources} src/videodec.cpp src/avc_decoder.cpp
  $<TARGET_OBJECTS:openh264_objects> $<TARGET_OBJECTS:libxaac_objects>)
target_include_directories(psvn_runtime PUBLIC include)
set_source_files_properties(src/at9_decoder.c PROPERTIES INCLUDE_DIRECTORIES ${CMAKE_SOURCE_DIR}/third_party/libatrac9)
set_source_files_properties(src/aac_decoder.c PROPERTIES INCLUDE_DIRECTORIES "${libxaac}/decoder;${libxaac}/common")
set_source_files_properties(src/avc_decoder.cpp PROPERTIES INCLUDE_DIRECTORIES ${openh264}/api/wels)
set_source_files_properties(src/gxm_vulkan.cpp PROPERTIES INCLUDE_DIRECTORIES ${CMAKE_SOURCE_DIR}/third_party/vulkan-headers)
target_link_libraries(psvn_runtime PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
if(WIN32)
  target_link_libraries(psvn_runtime PUBLIC winmm)
endif()
if(MSVC)
  target_compile_options(psvn_runtime PRIVATE /W4 /fp:strict)
  # The rasteriser and the sound mixer always round to nearest and read no FP flags.
  set_source_files_properties(src/gxm_render.cpp src/ngs.cpp PROPERTIES COMPILE_OPTIONS /fp:precise)
else()
  target_compile_options(psvn_runtime PRIVATE -Wall -Wextra -ffp-contract=off -fno-fast-math)
endif()
enable_testing()
add_executable(runtime-tests tests/runtime_tests.cpp)
target_link_libraries(runtime-tests PRIVATE psvn_runtime)
# It reads back its own aot-stop.txt, which every test executable writes to its directory.
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/runtime-contracts)
add_test(NAME runtime-contracts COMMAND runtime-tests)
set_tests_properties(runtime-contracts PROPERTIES WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/runtime-contracts)
add_executable(gxm-tests tests/gxm_tests.cpp)
target_link_libraries(gxm-tests PRIVATE psvn_runtime)
add_test(NAME gxm-contracts COMMAND gxm-tests)
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/shader_contract.cpp
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/make_shader_fixture.py ${CMAKE_BINARY_DIR}/shader_contract.cpp
  DEPENDS tests/make_shader_fixture.py scripts/usse.py scripts/spirv.py VERBATIM)
add_executable(usse-tests tests/usse_tests.cpp ${CMAKE_BINARY_DIR}/shader_contract.cpp)
target_link_libraries(usse-tests PRIVATE psvn_runtime)
add_test(NAME native-usse-contracts COMMAND usse-tests)
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/contract.cpp ${CMAKE_BINARY_DIR}/reachable.cpp
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/make_fixture.py ${CMAKE_BINARY_DIR}/contract.bin
  COMMAND psvn-aot ${CMAKE_BINARY_DIR}/contract.bin 4096 ${CMAKE_BINARY_DIR}/contract.cpp
  COMMAND psvn-aot ${CMAKE_BINARY_DIR}/contract.bin 4096 ${CMAKE_BINARY_DIR}/reachable.cpp reachable_code ${CMAKE_SOURCE_DIR}/tests/arm_entries.txt
  DEPENDS psvn-aot tests/make_fixture.py tests/arm_contract.S tests/arm_entries.txt VERBATIM)
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/split.cpp ${CMAKE_BINARY_DIR}/split_part0.cpp ${CMAKE_BINARY_DIR}/split_part1.cpp
  ${CMAKE_BINARY_DIR}/stubs.cpp ${CMAKE_BINARY_DIR}/stubs_part0.cpp ${CMAKE_BINARY_DIR}/stubs_part1.cpp
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/make_fixture.py ${CMAKE_BINARY_DIR}/split.bin padded
  COMMAND psvn-aot ${CMAKE_BINARY_DIR}/split.bin 4096 ${CMAKE_BINARY_DIR}/split.cpp split_code ${CMAKE_SOURCE_DIR}/tests/split_entries.txt
  COMMAND psvn-aot ${CMAKE_BINARY_DIR}/split.bin 4096 ${CMAKE_BINARY_DIR}/stubs.cpp stub_code ${CMAKE_SOURCE_DIR}/tests/split_entries.txt - ${CMAKE_SOURCE_DIR}/tests/split_stubs.txt
  DEPENDS psvn-aot tests/make_fixture.py tests/split_entries.txt tests/split_stubs.txt VERBATIM)
add_executable(aot-contracts tests/aot_tests.cpp ${CMAKE_BINARY_DIR}/contract.cpp ${CMAKE_BINARY_DIR}/reachable.cpp
  ${CMAKE_BINARY_DIR}/split.cpp ${CMAKE_BINARY_DIR}/split_part0.cpp ${CMAKE_BINARY_DIR}/split_part1.cpp
  ${CMAKE_BINARY_DIR}/stubs.cpp ${CMAKE_BINARY_DIR}/stubs_part0.cpp ${CMAKE_BINARY_DIR}/stubs_part1.cpp)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU") # as scripts/psvn.py does
  get_target_property(translated aot-contracts SOURCES)
  list(FILTER translated INCLUDE REGEX "^${CMAKE_BINARY_DIR}/")
  set_source_files_properties(${translated} PROPERTIES COMPILE_OPTIONS -fstrict-aliasing)
endif()
target_link_libraries(aot-contracts PRIVATE psvn_runtime)
add_test(NAME native-aot-contracts COMMAND aot-contracts)
add_test(NAME offline-module-discovery COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_discovery.py $<TARGET_FILE:psvn-aot>)
add_test(NAME repository COMMAND ${Python3_EXECUTABLE} -m unittest discover -s tests -v)
set_tests_properties(repository PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
# The desktop launcher needs Qt 6 and nothing else here does: AUTO builds it when Qt is found.
set(PSVITA_NATIVE_LAUNCHER AUTO CACHE STRING "Build the desktop launcher: AUTO, ON or OFF")
if(NOT PSVITA_NATIVE_LAUNCHER STREQUAL "OFF")
  execute_process(COMMAND ${Python3_EXECUTABLE} scripts/compute_version.py --current
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} OUTPUT_VARIABLE PSVITA_NATIVE_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE)
  if(NOT PSVITA_NATIVE_VERSION)
    set(PSVITA_NATIVE_VERSION 0.0.0-dev) # a source archive or shallow clone without history
  endif()
  add_subdirectory(launcher)
endif()
