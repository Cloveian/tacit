#include "tacit-panel/src/clip.h"

#include <QtCore/QByteArray>
#include <QtCore/QMimeData>
#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>

void set_clipboard(rust::Slice<const uint8_t> text, bool secret)
{
    auto *data = new QMimeData;
    // bytes, one copy fewer in Qt than a QString
    const QByteArray bytes(reinterpret_cast<const char *>(text.data()), static_cast<qsizetype>(text.size()));
    data->setData(QStringLiteral("text/plain;charset=utf-8"), bytes);
    data->setData(QStringLiteral("text/plain"), bytes);
    if (secret) {
        // KDE's "don't keep this" hint for clipboard managers
        data->setData(QStringLiteral("x-kde-passwordManagerHint"), QByteArrayLiteral("secret"));
    }
    QGuiApplication::clipboard()->setMimeData(data);
}

void clear_clipboard_if_ours()
{
    QClipboard *c = QGuiApplication::clipboard();
    if (c->ownsClipboard()) {
        c->clear();
    }
}
