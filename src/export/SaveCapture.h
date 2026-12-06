#pragma once

#include <QStringList>
#include <QThread>
#include <atomic>

namespace agp {

enum class SaveError { None, Cancelled, Source, Destination, Merge, Timeout };

class SaveCapture final : public QThread {
public:
    SaveCapture(QString mergecap, QStringList sources, QString destination);
    ~SaveCapture() override;

    void cancel() { cancelled_ = true; }
    SaveError result() const { return result_; }

protected:
    void run() override;

private:
    QString mergecap_;
    QStringList sources_;
    QString destination_;
    std::atomic_bool cancelled_{false};
    SaveError result_ = SaveError::None;
};

} // namespace agp
