#pragma once
// Версия сборки клиента. Значения приходят из app_version.h, который
// генерируется при каждой сборке (bump_version.cmake), поэтому подключается
// только этот маленький модуль, а не все модули клиента.
#include "client_common.hpp"

QString appVersion();
QString appBuildStamp();
QString appAuthor();
