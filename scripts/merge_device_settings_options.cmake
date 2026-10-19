# Merge deny-all base + optional device opt-ins into device_settings.options.
#
# cmake -DBASE=<path/to/device_settings.options.base>
#       -DOUT=<path/to/device_settings.options>
#       [-DPORT=<path/to/port/.../device_settings.options>]
#       [-DTEMPLATE=<path/to/device_settings.options.template>]
#       -P merge_device_settings_options.cmake
#
# PORT and TEMPLATE are never implied. No PORT and no TEMPLATE writes deny-all
# .base only so a protobuf device that forgot its options file fails at compile
# instead of silently getting every field. Unit tests pass the all-in template
# as -DPORT (or -DTEMPLATE) on purpose.

if(NOT BASE)
	message(FATAL_ERROR "merge_device_settings_options.cmake requires -DBASE=")
endif()
if(NOT OUT)
	message(FATAL_ERROR "merge_device_settings_options.cmake requires -DOUT=")
endif()

if(NOT EXISTS "${BASE}")
	message(FATAL_ERROR "BASE options file not found: ${BASE}")
endif()

file(READ "${BASE}" _combined)

if(PORT)
	if(NOT EXISTS "${PORT}")
		message(FATAL_ERROR "PORT options file not found: ${PORT}")
	endif()
	file(READ "${PORT}" _port)
	string(APPEND _combined "\n\n# --- device opt-ins (from ${PORT}) ---\n")
	string(APPEND _combined "${_port}")
	message(STATUS "Merged device settings options: ${BASE} + ${PORT} -> ${OUT}")
elseif(TEMPLATE)
	if(NOT EXISTS "${TEMPLATE}")
		message(FATAL_ERROR "TEMPLATE options file not found: ${TEMPLATE}")
	endif()
	file(READ "${TEMPLATE}" _template)
	string(APPEND _combined "\n\n# --- all-in opt-ins (from ${TEMPLATE}) ---\n")
	string(APPEND _combined "${_template}")
	message(STATUS "Merged device settings options: ${BASE} + ${TEMPLATE} -> ${OUT}")
else()
	message(STATUS "Merged device settings options: ${BASE} -> ${OUT} (deny-all, no opt-ins)")
endif()

file(WRITE "${OUT}" "${_combined}")
