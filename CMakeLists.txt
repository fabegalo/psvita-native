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
add_library(vita_decode STATIC third_party/vitarecomp/decode.c)
target_include_directories(vita_decode PUBLIC third_party/vitarecomp)
add_executable(psvn-aot tools/aot.cpp)
target_include_directories(psvn-aot PRIVATE include)
target_link_libraries(psvn-aot PRIVATE vita_decode)
add_library(psvn_runtime STATIC src/runtime.cpp src/storage.cpp src/fp.cpp src/gxm.cpp src/gxm_program.cpp src/gxm_patcher.cpp src/gxm_render.cpp src/usse.cpp)
target_include_directories(psvn_runtime PUBLIC include)
if(WIN32)
  target_link_libraries(psvn_runtime PUBLIC user32 gdi32 winmm)
endif()
if(MSVC)
  target_compile_options(psvn_runtime PRIVATE /W4 /fp:strict)
else()
  target_compile_options(psvn_runtime PRIVATE -Wall -Wextra -ffp-contract=off -fno-fast-math)
endif()
enable_testing()
add_executable(runtime-tests tests/runtime_tests.cpp)
target_link_libraries(runtime-tests PRIVATE psvn_runtime)
add_test(NAME runtime-contracts COMMAND runtime-tests)
add_executable(gxm-tests tests/gxm_tests.cpp)
target_link_libraries(gxm-tests PRIVATE psvn_runtime)
add_test(NAME gxm-contracts COMMAND gxm-tests)
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/shader_contract.cpp
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/make_shader_fixture.py ${CMAKE_BINARY_DIR}/shader_contract.cpp
  DEPENDS tests/make_shader_fixture.py scripts/usse.py VERBATIM)
add_executable(usse-tests tests/usse_tests.cpp ${CMAKE_BINARY_DIR}/shader_contract.cpp)
target_link_libraries(usse-tests PRIVATE psvn_runtime)
add_test(NAME native-usse-contracts COMMAND usse-tests)
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/contract.cpp ${CMAKE_BINARY_DIR}/reachable.cpp
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/make_fixture.py ${CMAKE_BINARY_DIR}/contract.bin
  COMMAND psvn-aot ${CMAKE_BINARY_DIR}/contract.bin 4096 ${CMAKE_BINARY_DIR}/contract.cpp
  COMMAND psvn-aot ${CMAKE_BINARY_DIR}/contract.bin 4096 ${CMAKE_BINARY_DIR}/reachable.cpp reachable_code ${CMAKE_SOURCE_DIR}/tests/arm_entries.txt
  DEPENDS psvn-aot tests/make_fixture.py tests/arm_contract.S tests/arm_entries.txt VERBATIM)
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/split.cpp ${CMAKE_BINARY_DIR}/split_part0.cpp ${CMAKE_BINARY_DIR}/split_part1.cpp
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/make_fixture.py ${CMAKE_BINARY_DIR}/split.bin padded
  COMMAND psvn-aot ${CMAKE_BINARY_DIR}/split.bin 4096 ${CMAKE_BINARY_DIR}/split.cpp split_code ${CMAKE_SOURCE_DIR}/tests/split_entries.txt
  DEPENDS psvn-aot tests/make_fixture.py tests/split_entries.txt VERBATIM)
add_executable(aot-contracts tests/aot_tests.cpp ${CMAKE_BINARY_DIR}/contract.cpp ${CMAKE_BINARY_DIR}/reachable.cpp
  ${CMAKE_BINARY_DIR}/split.cpp ${CMAKE_BINARY_DIR}/split_part0.cpp ${CMAKE_BINARY_DIR}/split_part1.cpp)
target_link_libraries(aot-contracts PRIVATE psvn_runtime)
add_test(NAME native-aot-contracts COMMAND aot-contracts)
add_test(NAME offline-module-discovery COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_discovery.py $<TARGET_FILE:psvn-aot>)
add_test(NAME repository COMMAND ${Python3_EXECUTABLE} -m unittest discover -s tests -v)
set_tests_properties(repository PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
