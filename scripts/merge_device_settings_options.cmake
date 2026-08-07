# Merge deny-all base + device opt-ins (or all-in template) into device_settings.options.
#
# cmake -DBASE=<path/to/device_settings.options.base>
#       -DOUT=<path/to/device_settings.options>
#       [-DPORT=<path/to/port/.../device_settings.options>]
#       [-DTEMPLATE=<path/to/device_settings.options.template>]
#       -P merge_device_settings_options.cmake
#
# If PORT is unset, TEMPLATE (default: device_settings.options.template next to BASE)
# is appended so bare generates / unit tests get all-in DeviceSettings.

if(NOT BASE)
	message(FATAL_ERROR "merge_device_settings_options.cmake requires -DBASE=")
endif()
if(NOT OUT)
	message(FATAL_ERROR "merge_device_settings_options.cmake requires -DOUT=")
endif()

if(NOT EXISTS "${BASE}")
	message(FATAL_ERROR "BASE options file not found: ${BASE}")
endif()

if(NOT TEMPLATE)
	get_filename_component(_BASE_DIR "${BASE}" DIRECTORY)
	set(TEMPLATE "${_BASE_DIR}/device_settings.options.template")
endif()

file(READ "${BASE}" _combined)

if(PORT AND EXISTS "${PORT}")
	file(READ "${PORT}" _port)
	string(APPEND _combined "\n\n# --- device opt-ins (from ${PORT}) ---\n")
	string(APPEND _combined "${_port}")
	message(STATUS "Merged device settings options: ${BASE} + ${PORT} -> ${OUT}")
elseif(PORT)
	message(WARNING "PORT options file not found (using base only): ${PORT}")
	message(STATUS "Merged device settings options: ${BASE} -> ${OUT}")
elseif(EXISTS "${TEMPLATE}")
	file(READ "${TEMPLATE}" _template)
	string(APPEND _combined "\n\n# --- all-in opt-ins (from ${TEMPLATE}) ---\n")
	string(APPEND _combined "${_template}")
	message(STATUS "Merged device settings options: ${BASE} + ${TEMPLATE} -> ${OUT}")
else()
	message(WARNING "No PORT and no TEMPLATE at ${TEMPLATE}; writing deny-all base only")
	message(STATUS "Merged device settings options: ${BASE} -> ${OUT} (no opt-ins)")
endif()

file(WRITE "${OUT}" "${_combined}")
