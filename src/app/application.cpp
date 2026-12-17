#include "app/application.h"

int run_app(int argc, char* argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName("NetGuard");
    app.setStyle("Fusion");

    QPalette dark;
    dark.setColor(QPalette::Window, QColor("#171b25"));
    dark.setColor(QPalette::WindowText, QColor("#e8edf7"));
    dark.setColor(QPalette::Base, QColor("#111520"));
    dark.setColor(QPalette::AlternateBase, QColor("#1b2333"));
    dark.setColor(QPalette::Text, QColor("#e8edf7"));
    dark.setColor(QPalette::PlaceholderText, QColor("#a8b4c9"));
    dark.setColor(QPalette::Button, QColor("#263349"));
    dark.setColor(QPalette::ButtonText, QColor("#e8edf7"));
    dark.setColor(QPalette::Highlight, QColor("#327d81"));
    dark.setColor(QPalette::HighlightedText, Qt::white);
    dark.setColor(QPalette::ToolTipBase, QColor("#263349"));
    dark.setColor(QPalette::ToolTipText, QColor("#e8edf7"));
    dark.setColor(QPalette::Disabled, QPalette::Text, QColor("#8896ae"));
    dark.setColor(QPalette::Disabled, QPalette::ButtonText, QColor("#8896ae"));
    app.setPalette(dark);
    app.setStyleSheet(R"(
        QPushButton { padding: 6px 12px; border-radius: 5px; border: 1px solid #3c4c65; }
        QPushButton:hover { background: #344762; }
        QPushButton#auditStart:enabled { background: #24696e; border-color: #3c9b99; font-weight: bold; }
        QLineEdit, QComboBox, QSpinBox { padding: 4px; border-radius: 4px; border: 1px solid #3c4c65; }
        QTableView { gridline-color: #283449; }
        QHeaderView::section { background: #263349; color: #e8edf7; padding: 5px;
                                border: none; border-right: 2px solid #8094af;
                                border-bottom: 1px solid #526581; }
        QHeaderView::section:hover { background: #344762; border-right-color: #83d8d4; }
        QTabWidget::pane { border: 1px solid #3c4c65; background: #171b25; }
        QTabBar::tab { padding: 7px 10px; background: #202b3d; border: 1px solid #3c4c65; }
        QTabBar::tab:selected { background: #2a4053; border-bottom: 2px solid #54aaa7; }
        QTabBar#workspace::tab { padding: 11px 22px; font-weight: bold; }
        QTabBar#workspace::tab:selected { background: #20494f; border-bottom: 3px solid #65c7bb; }
        QPlainTextEdit { padding: 7px; border: 1px solid #36465d; }
        QCheckBox::indicator { width: 14px; height: 14px; border: 1px solid #8595ac; border-radius: 3px; }
        QCheckBox::indicator:checked { background: #327d81; border: 2px solid #ace5dc; }
        QCheckBox::indicator:disabled { border-color: #4c586d; }
    )");
    app.setWindowIcon(QIcon(QApplication::applicationDirPath() + "/../data/netguard.png"));

    const int fontId =
        QFontDatabase::addApplicationFont(QApplication::applicationDirPath() + "/../fonts/DejaVuSans.ttf");
    if (fontId >= 0)
    {
        const QStringList families = QFontDatabase::applicationFontFamilies(fontId);
        if (!families.isEmpty())
        {
            QFont font = app.font();
            font.setFamily(families.first());
            app.setFont(font);
        }
    }

    MainWindow window(app.arguments());
    window.show();
    return app.exec();
}
