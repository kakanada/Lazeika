/*
 * lwipopts.h — конфигурация lwIP 2.2.0 для userspace-стека TUN-режима
 * «Лазейки» (cpp/src/tun_stack.cpp).
 *
 * Модель: NO_SYS=1, один виртуальный netif. Пакеты приходят из TUN через
 * tun_stack, lwIP терминирует TCP/UDP и отдаёт пакеты обратно в очередь TUN.
 * Адрес/порт назначения при входящем соединении берётся из IP-заголовка — для
 * этого в lwIP сделаны минимальные правки (см. patches/0001-any-dest.patch и
 * комментарии «Лазейка» patch в исходниках).
 *
 * Зависимости от Qt/Windows нет: только libc.
 */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

/* ---- системная модель ------------------------------------------------- */
#define NO_SYS                          1
#define LWIP_SINGLE_NETIF               1
#define SYS_LIGHTWEIGHT_PROT            0
/* TCP-таймеры и таймауты нужны (retransmit, TIME_WAIT, IP-реассемблинг). */
#define LWIP_TIMERS                     1
/* В release проверки-ассерты lwIP выключены: на вход идёт недоверенный трафик,
   а падать процесс не должен. LWIP_ERROR (проверки аргументов) остаются. */
#define LWIP_NOASSERT                   1

/* ---- протоколы -------------------------------------------------------- */
#define LWIP_IPV4                       1
#define LWIP_IPV6                       0
#define LWIP_TCP                        1
#define LWIP_UDP                        1
#define LWIP_ICMP                       1
#define LWIP_RAW                        0
#define LWIP_DNS                        0   /* DNS резолвит цепочка, см. StackCallbacks */
#define LWIP_ARP                        0
#define LWIP_ETHERNET                   0
#define LWIP_DHCP                       0
#define LWIP_AUTOIP                     0
#define LWIP_IGMP                       0
#define LWIP_UDPLITE                    0
#define LWIP_SNMP                       0
#define LWIP_PPP_SUPPORT                0
#define LWIP_ALTCP                      0
#define LWIP_ALTCP_TLS                  0
#define LWIP_NETCONN                    0
#define LWIP_SOCKET                     0
#define LWIP_NETIF_API                  0

/* ---- правки для TUN-стека -------------------------------------------- */
/* Принимать IPv4 на любой адрес; слушатель TCP на любой адрес/порт;
   UDP-датаграммы без PCB отдавать приложению. */
#define LWIP_ANY_DEST_ACCEPT            1
#define LWIP_TCP_ANY_DEST               1
#define LWIP_UDP_ANY_DEST               1

/* ---- память ----------------------------------------------------------- */
#define MEM_LIBC_MALLOC                 0
#define MEM_SIZE                        (2 * 1024 * 1024)
#define MEMP_MEM_MALLOC                 0
#define MEM_ALIGNMENT                   8
#define MEMP_OVERFLOW_CHECK             0
#define MEMP_SANITY_CHECK               0

#define PBUF_POOL_SIZE                  256
#define PBUF_POOL_BUFSIZE               1600
/* TUN-пакеты — «голый» IPv4, без Ethernet-заголовка. */
#define PBUF_LINK_HLEN                  0
#define PBUF_LINK_ENCAPSULATION_HLEN    0

/* Лимиты модуля: <=256 TCP-соединений, <=64 UDP-потоков (tun_stack.cpp).
   Запас в пулах — под SYN_RCVD/TIME_WAIT и временные PCB. */
#define MEMP_NUM_TCP_PCB                320
#define MEMP_NUM_TCP_PCB_LISTEN         4
#define MEMP_NUM_TCP_SEG                512
#define MEMP_NUM_UDP_PCB                4
#define MEMP_NUM_REASSDATA              8
#define IP_REASS_MAX_PBUFS              32

/* ---- TCP --------------------------------------------------------------- */
#define TCP_MSS                         1240   /* MTU 1280 - 40 */
#define TCP_WND                         65535
#define TCP_SND_BUF                     32768
#define TCP_SND_QUEUELEN                128
#define TCP_QUEUE_OOSEQ                 1
#define TCP_OOSEQ_MAX_BYTES             (256 * 1024)
#define TCP_OOSEQ_MAX_PBUFS             64
#define LWIP_TCP_SACK_OUT               0
#define LWIP_TCP_TIMESTAMPS             0
#define LWIP_WND_SCALE                  0
#define TCP_LISTEN_BACKLOG              0
#define LWIP_TCP_KEEPALIVE              0

/* ---- IP / ICMP -------------------------------------------------------- */
#define IP_REASSEMBLY                   1
#define IP_FRAG                         1
#define IP_FORWARD                      0
#define IP_ACCEPT_LINK_LAYER_ADDRESSING 0
#define IP_DEFAULT_TTL                  64
#define TCP_TTL                         64
#define UDP_TTL                         64
#define ICMP_TTL                        64
#define LWIP_MULTICAST_PING             0
#define LWIP_BROADCAST_PING             0

/* ---- netif / прочее --------------------------------------------------- */
#define LWIP_NETIF_HOSTNAME             0
#define LWIP_NETIF_STATUS_CALLBACK      0
#define LWIP_NETIF_LINK_CALLBACK        0
#define LWIP_NETIF_REMOVE_CALLBACK      0
#define LWIP_NETIF_LOOPBACK             0
#define LWIP_NETIF_EXT_STATUS_CALLBACK  0
#define LWIP_HAVE_LOOPIF                0
#define LWIP_CALLBACK_API               1
#define LWIP_MULTICAST_TX_OPTIONS       0
#define IP_SOF_BROADCAST                0
#define IP_SOF_BROADCAST_RECV           0
#define SO_REUSE                        0

/* ---- статистика/отладка ----------------------------------------------- */
#define LWIP_STATS                      0
#define MIB2_STATS                      0
#define LWIP_DEBUG                      0

/* ---- контрольные суммы ------------------------------------------------ */
#define CHECKSUM_GEN_IP                 1
#define CHECKSUM_GEN_UDP                1
#define CHECKSUM_GEN_TCP                1
#define CHECKSUM_GEN_ICMP               1
#define CHECKSUM_CHECK_IP               1
#define CHECKSUM_CHECK_UDP              1
#define CHECKSUM_CHECK_TCP              1
#define CHECKSUM_CHECK_ICMP             1

#endif /* LWIPOPTS_H */
