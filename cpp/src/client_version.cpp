#include "client_version.hpp"

#include "app_version.h"

QString appVersion() { return QStringLiteral(APP_VERSION); }
QString appBuildStamp() { return QStringLiteral(APP_BUILD_STAMP); }
QString appAuthor() { return QStringLiteral(APP_AUTHOR); }
