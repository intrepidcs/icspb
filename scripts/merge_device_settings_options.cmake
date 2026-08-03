# Merge deny-all base + optional device opt-in into device_settings.options.
#
# cmake -DBASE=<path/to/device_settings.options.base>
#       -DOUT=<path/to/device_settings.options>
#       [-DPORT=<path/to/port/.../device_settings.options>]
#       -P merge_device_settings_options.cmake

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

if(PORT AND EXISTS "${PORT}")
	file(READ "${PORT}" _port)
	string(APPEND _combined "\n\n# --- device opt-ins (from ${PORT}) ---\n")
	string(APPEND _combined "${_port}")
	message(STATUS "Merged device settings options: ${BASE} + ${PORT} -> ${OUT}")
elseif(PORT)
	message(WARNING "PORT options file not found (using base only): ${PORT}")
	message(STATUS "Merged device settings options: ${BASE} -> ${OUT}")
else()
	message(STATUS "Merged device settings options: ${BASE} -> ${OUT} (no port opt-ins)")
endif()

file(WRITE "${OUT}" "${_combined}")
