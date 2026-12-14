#include "ui/policy_tab.h"

PolicyTab::PolicyTab(QTabWidget* tabs) : QWidget(tabs)
{
    layout_ = new QVBoxLayout(this);
    const int index = tabs->addTab(this, "Защищённость");
    library_.setLoadHints(QLibrary::PreventUnloadHint);
    library_.setFileName(QApplication::applicationDirPath() + "/../modules/libnetguard-policy.so");

    error_ = new QLabel(this);
    error_->setWordWrap(true);
    layout_->addWidget(error_);
    connect(tabs,
            &QTabWidget::currentChanged,
            this,
            [this, index](int current)
            {
                if (current == index && !loaded_)
                    loadModule();
            });
}

void PolicyTab::loadModule()
{
    const CreatePolicyWidget create =
        reinterpret_cast<CreatePolicyWidget>(library_.resolve("create_policy_widget"));
    if (!create)
    {
        error_->setText("Не удалось загрузить модуль проверки защищённости. " + library_.errorString());
        return;
    }

    loaded_ = true;
    error_->hide();
    layout_->addWidget(create(this));
}
