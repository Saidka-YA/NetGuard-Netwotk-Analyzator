CXX = g++
BUILD = build
CXXFLAGS = -std=c++17 -Wall -Wextra -pedantic -O2 -fPIC -pthread
MULTIARCH = $(shell $(CXX) -print-multiarch)
QT = /usr/include/$(MULTIARCH)/qt6
QTFLAGS = -I$(QT) -I$(QT)/QtCore -I$(QT)/QtGui -I$(QT)/QtWidgets -I$(QT)/QtNetwork
WIDGETS = -lQt6Widgets -lQt6Gui -lQt6Core
HEADERS = $(wildcard include/*.h) $(wildcard src/*.h)
CORE = $(BUILD)/audit.o $(BUILD)/audit_text_utils.o $(BUILD)/audit_probes.o \
	$(BUILD)/audit_scope.o $(BUILD)/audit_parser.o $(BUILD)/audit_parser_ip.o \
	$(BUILD)/audit_parser_link_layer.o $(BUILD)/audit_scan.o $(BUILD)/audit_run.o
CAPTURE = $(BUILD)/capture_channel.o
MODULE = $(BUILD)/modules/libnetguard-policy.so
ASSETS = $(BUILD)/data/netguard.png $(BUILD)/data/cve-demo.json

all: $(BUILD)/bin/netguard $(BUILD)/bin/netguard-capture $(MODULE) $(BUILD)/modules/libnetguard-capture.so $(ASSETS)

$(BUILD)/data/%: data/%
	mkdir -p $(@D)
	cp $< $@

$(BUILD)/%.o: src/%.cpp $(HEADERS)
	mkdir -p $(BUILD)
	$(CXX) $(CXXFLAGS) -Iinclude $(QTFLAGS) -c $< -o $@

APP = $(BUILD)/main.o $(BUILD)/application.o $(BUILD)/main_window.o \
	$(BUILD)/main_window_results.o \
	$(BUILD)/main_window_device_card.o $(BUILD)/main_window_capture.o \
	$(BUILD)/main_window_audit.o $(BUILD)/main_window_tools.o \
	$(BUILD)/main_window_reports.o $(BUILD)/application_helpers.o \
	$(BUILD)/network_interface.o $(BUILD)/report.o

$(BUILD)/bin/netguard: $(APP) $(CORE)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $^ $(WIDGETS) -lpcap -o $@

$(BUILD)/bin/netguard-capture: $(BUILD)/capture_helper.o $(CAPTURE)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/modules/libnetguard-capture.so: $(CAPTURE)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -shared $^ -o $@

$(MODULE): $(BUILD)/policy_module.o $(BUILD)/policy_check.o
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -shared $^ $(WIDGETS) -lQt6Network -o $@

$(BUILD)/core_tests: tests/core.cpp $(CORE)
	$(CXX) $(CXXFLAGS) -Iinclude $^ -lpcap -o $@

$(BUILD)/report_diff: tests/report_diff.cpp $(BUILD)/report.o $(BUILD)/application_helpers.o $(CORE)
	$(CXX) $(CXXFLAGS) -Iinclude $(QTFLAGS) $^ $(WIDGETS) -lpcap -o $@

$(BUILD)/integration_loopback: tests/integration_loopback.cpp $(CORE)
	$(CXX) $(CXXFLAGS) -Iinclude $^ -lpcap -o $@

$(BUILD)/policy_tests: tests/policy.cpp $(BUILD)/policy_check.o
	$(CXX) $(CXXFLAGS) -Iinclude $(QTFLAGS) $^ -lQt6Network -lQt6Core -o $@

test: all $(BUILD)/core_tests $(BUILD)/report_diff $(BUILD)/integration_loopback $(BUILD)/policy_tests
	$(BUILD)/core_tests
	$(BUILD)/report_diff
	$(BUILD)/integration_loopback
	$(BUILD)/policy_tests

clean:
	rm -rf -- $(BUILD)

.PHONY: all test clean
