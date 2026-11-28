/*
 * arch/cc.h — платформенный слой lwIP для userspace-стека TUN-режима
 * «Лазейки» (Windows, MSVC или MinGW).
 *
 * lwIP всегда включает "arch/cc.h"; отдельный arch/sys_arch.h не нужен,
 * потому что порт собран с NO_SYS=1.
 */
#ifndef LWIP_ARCH_CC_H
#define LWIP_ARCH_CC_H

/* Windows — little-endian на всех поддерживаемых архитектурах. */
#ifndef BYTE_ORDER
#define BYTE_ORDER LITTLE_ENDIAN
#endif

/* SYS_LIGHTWEIGHT_PROT=0; тип нужен только для полноты интерфейса. */
typedef unsigned int sys_prot_t;

/* Диагностика/ассерты lwIP: в release молчим и не зависим от stdio.
   Внешний код (tun_stack.cpp) сам считает и показывает статистику. */
#ifndef LWIP_PLATFORM_DIAG
#define LWIP_PLATFORM_DIAG(x) do { } while (0)
#endif
#ifndef LWIP_PLATFORM_ASSERT
#define LWIP_PLATFORM_ASSERT(x) do { } while (0)
#endif

/* Генератор случайных чисел для ISN/эфемерных портов; реализация —
   в tun_stack.cpp (внешняя C-функция). В C++ TU объявление должно иметь
   C-linkage, иначе конфликт с определением extern "C" в tun_stack.cpp. */
#ifdef __cplusplus
extern "C" {
#endif
extern unsigned int lwip_port_rand(void);
#ifdef __cplusplus
}
#endif
#define LWIP_RAND() (lwip_port_rand())

#endif /* LWIP_ARCH_CC_H */
