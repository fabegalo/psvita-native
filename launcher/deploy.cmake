# Copies the Qt runtime next to the launcher (Windows). A failure only warns:
# the launcher still runs with Qt's bin directory on PATH.
execute_process(COMMAND "${WINDEPLOYQT}" --qmldir "${QML_DIR}" --no-translations --no-system-d3d-compiler
                        --no-opengl-sw --no-compiler-runtime --verbose 0 "${TARGET}"
                RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE output)
if(NOT result EQUAL 0)
  message(WARNING "windeployqt failed (${result}); run the launcher with Qt's bin directory on PATH.\n${output}")
endif()
