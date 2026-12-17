CXX = g++
BUILD = build
CXXFLAGS = -std=c++17 -Wall -Wextra -pedantic -O2 -fPIC -pthread
MULTIARCH = $(shell $(CXX) -print-multiarch)
QT = $(firstword $(wildcard /usr/include/$(MULTIARCH)/qt6 /usr/include/qt6))
QTFLAGS = -I$(QT) -I$(QT)/QtCore -I$(QT)/QtGui -I$(QT)/QtWidgets -I$(QT)/QtNetwork
WIDGETS = -lQt6Widgets -lQt6Gui -lQt6Core
HEADERS = $(wildcard include/*/*.h)
CORE = $(BUILD)/audit/audit.o $(BUILD)/audit/audit_findings.o $(BUILD)/audit/audit_capture.o \
	$(BUILD)/audit/audit_text_utils.o $(BUILD)/audit/audit_probes.o $(BUILD)/audit/audit_scope.o \
	$(BUILD)/parsers/frame_parser.o $(BUILD)/parsers/ipv4_parser.o $(BUILD)/parsers/neighbor_parser.o \
	$(BUILD)/parsers/name_parser.o $(BUILD)/audit/audit_scan.o $(BUILD)/audit/audit_run.o
CAPTURE = $(BUILD)/capture/capture_channel.o
MODULE = $(BUILD)/modules/libnetguard-policy.so
ASSETS = $(BUILD)/data/policy-legacy.json $(BUILD)/data/policy-local.json $(BUILD)/data/policy-rules.json $(BUILD)/data/policy-example.json $(BUILD)/data/netguard.png $(BUILD)/data/cve-demo.json

all: $(BUILD)/bin/netguard $(BUILD)/bin/netguard-capture $(MODULE) $(BUILD)/modules/libnetguard-capture.so $(ASSETS)

$(BUILD)/data/%: data/%
	mkdir -p $(@D)
	cp $< $@

$(BUILD)/%.o: src/%.cpp $(HEADERS)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -Iinclude $(QTFLAGS) -c $< -o $@

REPORT = $(BUILD)/reports/report.o $(BUILD)/reports/report_comparison.o $(BUILD)/ui/application_helpers.o
UI = $(BUILD)/ui/main_window.o $(BUILD)/ui/audit_form.o $(BUILD)/ui/audit_status.o \
	$(BUILD)/capture/capture_access.o $(BUILD)/ui/capture_mode.o $(BUILD)/ui/network_interface.o \
	$(BUILD)/results/result_tabs.o $(BUILD)/results/result_tables.o $(BUILD)/ui/table_factory.o \
	$(BUILD)/results/device_inventory.o $(BUILD)/results/device_card.o $(BUILD)/ui/policy_tab.o \
	$(BUILD)/ui/snmp_query.o $(BUILD)/ui/catalog_dialog.o $(BUILD)/ui/report_dialog.o $(REPORT)
APP = $(BUILD)/app/main.o $(BUILD)/app/application.o $(UI)

$(BUILD)/bin/netguard: $(APP) $(CORE)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $^ $(WIDGETS) -lpcap -o $@

$(BUILD)/bin/netguard-capture: $(BUILD)/capture/capture_helper.o $(CAPTURE)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/modules/libnetguard-capture.so: $(CAPTURE)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -shared $^ -o $@

POLICY_CHECK = $(BUILD)/policy/local_policy.o $(BUILD)/policy/policy_conditions.o $(BUILD)/policy/policy_profile.o $(BUILD)/policy/policy_diff.o $(BUILD)/policy/policy_check.o $(BUILD)/policy/policy_rules.o

$(MODULE): $(BUILD)/ui/table_factory.o $(BUILD)/policy/policy_module.o \
	$(BUILD)/policy/policy_reports.o $(POLICY_CHECK)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -shared $^ $(WIDGETS) -lQt6Network -o $@

$(BUILD)/core_tests: tests/core.cpp $(CORE)
	$(CXX) $(CXXFLAGS) -Iinclude $^ -lpcap -o $@

$(BUILD)/report_diff: tests/report_diff.cpp $(REPORT) $(CORE)
	$(CXX) $(CXXFLAGS) -Iinclude $(QTFLAGS) $^ $(WIDGETS) -lpcap -o $@

$(BUILD)/integration_loopback: tests/integration_loopback.cpp $(CORE)
	$(CXX) $(CXXFLAGS) -Iinclude $^ -lpcap -o $@

$(BUILD)/policy_tests: tests/policy.cpp $(POLICY_CHECK)
	$(CXX) $(CXXFLAGS) -Iinclude $(QTFLAGS) $^ -lQt6Network -lQt6Core -o $@

$(BUILD)/bin/ui_tests: tests/ui.cpp $(UI) $(CORE)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -Iinclude $(QTFLAGS) $^ $(WIDGETS) -lpcap -o $@

test-ui: $(ASSETS) $(BUILD)/bin/ui_tests $(MODULE)
	QT_QPA_PLATFORMTHEME=generic QT_QPA_PLATFORM=offscreen $(BUILD)/bin/ui_tests

test: test-ui all $(BUILD)/core_tests $(BUILD)/report_diff $(BUILD)/integration_loopback $(BUILD)/policy_tests
	$(BUILD)/core_tests
	$(BUILD)/report_diff
	$(BUILD)/integration_loopback
	$(BUILD)/policy_tests

clean:
	rm -rf -- $(BUILD)

.PHONY: all test test-ui clean
