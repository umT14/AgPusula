cmake_minimum_required(VERSION 3.21)
project(AgPusula VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 6.4 REQUIRED COMPONENTS Core Network Widgets)

add_library(agpusula_core STATIC
    src/analysis/Packet.cpp
    src/analysis/Dissector.cpp
    src/analysis/Decoder.cpp
    src/analysis/Rules.cpp
    src/capture/Capture.cpp
    src/capture/CaptureFile.cpp
    src/capture/Segments.cpp
    src/export/Csv.cpp
    src/export/SaveCapture.cpp
    src/model/PacketFilter.cpp
    src/model/PacketTableModel.cpp
    src/session/Session.cpp
    src/session/Tools.cpp
)
target_include_directories(agpusula_core PUBLIC src)
target_link_libraries(agpusula_core PUBLIC Qt6::Core Qt6::Network)

add_library(agpusula_ui STATIC src/ui/MainWindow.cpp src/ui/FindingsPanel.cpp src/ui/CaptureDialog.cpp)
target_link_libraries(agpusula_ui PUBLIC agpusula_core Qt6::Widgets)
qt_add_resources(agpusula_ui "sample_capture"
    PREFIX "/ornek" BASE tests/fixtures FILES tests/fixtures/etiketler-30.pcapng)

add_executable(AgPusula MACOSX_BUNDLE src/main.cpp)
target_link_libraries(AgPusula PRIVATE agpusula_ui)
set_target_properties(AgPusula PROPERTIES
    MACOSX_BUNDLE_BUNDLE_NAME "AğPusula"
    MACOSX_BUNDLE_GUI_IDENTIFIER "org.agpusula.desktop"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}"
)

add_executable(agpusula_capture_helper src/capture/LiveCaptureMain.cpp)
target_link_libraries(agpusula_capture_helper PRIVATE agpusula_core)
set_target_properties(agpusula_capture_helper PROPERTIES OUTPUT_NAME agpusula-capture)
if(WIN32)
    set(AGPUSULA_PCAP_ROOT "" CACHE PATH "Npcap SDK")
    find_path(AGPUSULA_PCAP_INCLUDE_DIR NAMES pcap.h HINTS "${AGPUSULA_PCAP_ROOT}" PATH_SUFFIXES Include REQUIRED)
    target_include_directories(agpusula_capture_helper PRIVATE "${AGPUSULA_PCAP_INCLUDE_DIR}")
elseif(APPLE)
    target_link_libraries(agpusula_capture_helper PRIVATE pcap)
    set_target_properties(agpusula_capture_helper PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "$<TARGET_BUNDLE_DIR:AgPusula>/Contents/MacOS")
else()
    find_path(AGPUSULA_PCAP_INCLUDE_DIR NAMES pcap.h REQUIRED)
    find_library(AGPUSULA_PCAP_LIBRARY NAMES pcap REQUIRED)
    target_include_directories(agpusula_capture_helper PRIVATE "${AGPUSULA_PCAP_INCLUDE_DIR}")
    target_link_libraries(agpusula_capture_helper PRIVATE "${AGPUSULA_PCAP_LIBRARY}")
endif()
add_dependencies(AgPusula agpusula_capture_helper)
install(TARGETS AgPusula BUNDLE DESTINATION . RUNTIME DESTINATION bin)
if(NOT APPLE)
    install(TARGETS agpusula_capture_helper RUNTIME DESTINATION bin)
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 6.4 REQUIRED COMPONENTS Test Network)
    find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)

    function(add_agpusula_test name source)
        add_executable(agpusula_${name} ${source})
        target_link_libraries(agpusula_${name} PRIVATE agpusula_ui Qt6::Test)
        target_compile_definitions(agpusula_${name} PRIVATE
            FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures"
            PYTHON_EXECUTABLE="${Python3_EXECUTABLE}")
        add_test(NAME ${name} COMMAND agpusula_${name})
        set_tests_properties(${name} PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 60)
    endfunction()

    add_agpusula_test(smoke tests/SmokeTest.cpp)
    add_agpusula_test(offline tests/OfflineTest.cpp)
    add_agpusula_test(findings tests/FindingsTest.cpp)
    add_agpusula_test(dissector tests/DissectorTest.cpp)
    add_agpusula_test(capture tests/CaptureTest.cpp)
    add_agpusula_test(capture_file tests/CaptureFileTest.cpp)
    add_agpusula_test(lifecycle tests/LifecycleTest.cpp)
    add_agpusula_test(resources tests/ResourceTest.cpp)
    set_tests_properties(resources PROPERTIES TIMEOUT 90)

    add_executable(agpusula_fake_tool tests/FakeTool.cpp)
    target_link_libraries(agpusula_fake_tool PRIVATE agpusula_core)
    target_compile_definitions(agpusula_fake_tool PRIVATE FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
    add_dependencies(agpusula_lifecycle agpusula_fake_tool)
    target_compile_definitions(agpusula_lifecycle PRIVATE FAKE_TOOL="$<TARGET_FILE:agpusula_fake_tool>")
    target_compile_definitions(agpusula_resources PRIVATE
        GENERATOR_SCRIPT="${CMAKE_CURRENT_SOURCE_DIR}/tests/generate_fixtures.py")

    add_executable(agpusula_livecheck tests/LiveCheck.cpp)
    target_link_libraries(agpusula_livecheck PRIVATE agpusula_core Qt6::Test Qt6::Network)
    target_compile_definitions(agpusula_livecheck PRIVATE FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
    foreach(test capture lifecycle resources livecheck)
        add_dependencies(agpusula_${test} agpusula_capture_helper)
        target_compile_definitions(agpusula_${test} PRIVATE CAPTURE_HELPER="$<TARGET_FILE:agpusula_capture_helper>")
    endforeach()
endif()
