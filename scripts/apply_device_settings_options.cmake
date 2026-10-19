# Apply device_settings.options.base + optional port opt-ins before nanopb generate.
#
# Expected variables (set by caller):
#   NANOPB_PROTOS_DIR — absolute path to device-protos/protos
# Optional:
#   NANOPB_DEVICE_SETTINGS_OPTIONS_PORT — path to port/.../device_settings.options
#
# Always rebuilds protos/settings/device/v1/device_settings.options from .base
# so repeated configures never stack opt-ins on a previously merged file.
# The .options file is a build artifact and is not kept in source control.
# If NANOPB_DEVICE_SETTINGS_OPTIONS_PORT is unset, the merge is deny-all .base
# only (the all-in template is not applied).

if(NOT NANOPB_PROTOS_DIR)
	message(FATAL_ERROR "apply_device_settings_options.cmake requires NANOPB_PROTOS_DIR")
endif()

set(_DS_OPTIONS_DIR "${NANOPB_PROTOS_DIR}/settings/device/v1")
set(_DS_OPTIONS_BASE "${_DS_OPTIONS_DIR}/device_settings.options.base")
set(_DS_OPTIONS_OUT "${_DS_OPTIONS_DIR}/device_settings.options")
set(_DS_MERGE_SCRIPT "${NANOPB_PROTOS_DIR}/../scripts/merge_device_settings_options.cmake")

if(NOT EXISTS "${_DS_OPTIONS_BASE}")
	message(FATAL_ERROR "device_settings.options.base not found at ${_DS_OPTIONS_BASE}")
endif()

# -D definitions must come before -P; args after -P are script argv, not cache entries.
set(_DS_MERGE_ARGS
	"-DBASE=${_DS_OPTIONS_BASE}"
	"-DOUT=${_DS_OPTIONS_OUT}"
)
if(NANOPB_DEVICE_SETTINGS_OPTIONS_PORT)
	list(APPEND _DS_MERGE_ARGS "-DPORT=${NANOPB_DEVICE_SETTINGS_OPTIONS_PORT}")
endif()
list(APPEND _DS_MERGE_ARGS -P "${_DS_MERGE_SCRIPT}")

execute_process(
	COMMAND ${CMAKE_COMMAND} ${_DS_MERGE_ARGS}
	RESULT_VARIABLE _DS_MERGE_RESULT
)
if(NOT _DS_MERGE_RESULT EQUAL 0)
	message(FATAL_ERROR "Failed to merge device_settings.options (exit ${_DS_MERGE_RESULT})")
endif()
