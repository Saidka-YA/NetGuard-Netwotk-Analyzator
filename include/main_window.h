#pragma once

#include "application_helpers.h"
#include "audit.h"
#include "capture_channel.h"
#include "network_interface.h"
#include "policy_module.h"
#include "report.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLibrary>
#include <QLineEdit>
#include <QLocale>
#include <QMainWindow>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>

#include <arpa/inet.h>
#include <net/ethernet.h>
#include <pwd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>

using namespace std;

class MainWindow : public QMainWindow
{
public:
    explicit MainWindow(const QStringList& arguments);
    ~MainWindow() override;

private:
    void buildUi();
    void buildAuditControls(QVBoxLayout* layout);
    void buildActionBar(QVBoxLayout* layout);
    void buildResultTabs();
    void buildInventoryTab();
    void buildNeighborTab();
    void buildPolicyTab();
    QTableWidget* createTable(const QStringList& headers);
    QString argumentValue(const QString& name) const;

    void connectSignals();
    void connectCaptureHandlers();
    void connectAuditSignals();
    void connectReportSignals();
    void connectToolSignals();
    void loadPolicyModule(int index);

    void setupCaptureMode();
    void refreshCaptureMode();
    void requestFullMode();
    void handlePermissionFinished(int code, QProcess::ExitStatus status);
    void handlePermissionError(QProcess::ProcessError error);
    void closeCaptureListener();
    void releaseCaptureSocket();

    bool updateScopePreview();
    void updateScopePreviewText(bool valid, const string& effective, uint64_t count, const string& error);
    void startAudit();
    bool readAuditConfig(AuditConfig& config);
    bool confirmAuditScope(const AuditConfig& config);
    bool selectPcapPath(AuditConfig& config);
    bool selectedDeviceInAuditScope(QString& address) const;
    bool prepareSnmpCommand(QString& program, QStringList& prefix);
    bool showSnmpCommandError(const QString& program);
    void startSnmpProcess(const QString& program, const QStringList& prefix, const QString& address);
    void connectSnmpProcess(QProcess* process, const QString& address);
    void showSnmpResult(QProcess* process, const QString& address, int code, QProcess::ExitStatus status);
    void stopAudit();

    void refreshUi();
    void refreshStatus(const AuditSnapshot& snapshot);
    void refreshDeviceTable(const AuditSnapshot& snapshot);
    void refreshPortTable(const AuditSnapshot& snapshot);
    void refreshNeighborTable(const AuditSnapshot& snapshot);
    void refreshFindingTable(const AuditSnapshot& snapshot);
    void colorFindingSeverity(int row, const string& severity);
    QString arpSources(const Device& device) const;
    QString openPorts(const Device& device) const;
    void updateCaptureNote(const AuditSnapshot& snapshot);
    void updateDeviceCard(const AuditSnapshot& snapshot);
    QString deviceDetails(const AuditSnapshot& snapshot, const Device& device) const;
    void appendDeviceSources(QStringList& lines, const Device& device) const;
    void appendDeviceFindings(QStringList& lines, const AuditSnapshot& snapshot, const Device& device) const;

    void saveAuditReport();
    void writeAuditReport(const AuditSnapshot& snapshot, const QString& path);
    void compareAuditReports();
    bool readPreviousReport(QJsonObject& report);
    bool sameAuditScope(const QJsonObject& previous, const QJsonObject& current) const;
    void showAuditChanges(const QJsonArray& changes);
    void runSnmpQuery();
    void checkCveCatalog();
    QString promptCpe();
    bool readCveCatalog(QJsonArray& catalog);
    void showCveMatches(const QJsonArray& catalog, const QString& cpe);

    QStringList arguments_;
    AuditEngine engine_;
    QTimer refreshTimer_;
    QTemporaryDir permissionDirectory_;
    QString capturePath_;
    QString requestedCaptureInterface_;
    QString captureInterface_;
    QLibrary* captureLibrary_ = nullptr;
    CaptureListen captureListen_ = nullptr;
    CaptureReceive captureReceive_ = nullptr;
    QProcess* permissionProcess_ = nullptr;
    int captureListener_ = -1;
    int captureSocket_ = -1;
    bool nativeCapture_ = false;
    bool captureAvailable_ = false;
    bool policyLoaded_ = false;

    QComboBox* interfaceBox_ = nullptr;
    QLineEdit* cidrInput_ = nullptr;
    QLineEdit* portsInput_ = nullptr;
    QSpinBox* durationInput_ = nullptr;
    QCheckBox* icmpCheck_ = nullptr;
    QCheckBox* savePcapCheck_ = nullptr;
    QLabel* scopePreview_ = nullptr;
    QLabel* modeLabel_ = nullptr;
    QLabel* summaryLabel_ = nullptr;
    QLabel* captureNote_ = nullptr;
    QProgressBar* progressBar_ = nullptr;
    QPushButton* enableCaptureButton_ = nullptr;
    QPushButton* startButton_ = nullptr;
    QPushButton* stopButton_ = nullptr;
    QPushButton* saveButton_ = nullptr;
    QPushButton* compareButton_ = nullptr;
    QPushButton* snmpButton_ = nullptr;
    QPushButton* cveButton_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    QTableWidget* devicesTable_ = nullptr;
    QTableWidget* portsTable_ = nullptr;
    QTableWidget* neighborsTable_ = nullptr;
    QTableWidget* findingsTable_ = nullptr;
    QTableWidget* changesTable_ = nullptr;
    QPlainTextEdit* deviceCard_ = nullptr;
    QWidget* policyPage_ = nullptr;
    QVBoxLayout* policyLayout_ = nullptr;
    QLabel* policyError_ = nullptr;
    QLibrary* policyLibrary_ = nullptr;
    int policyTab_ = -1;
};
