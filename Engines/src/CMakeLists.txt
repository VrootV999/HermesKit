# add_subdirectory(core)
# add_subdirectory(engines)

file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/core/*.cpp")
target_sources(HermesKit PRIVATE ${CORE_SOURCE})
