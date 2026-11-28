Правки lwIP для TUN-режима «Лазейки»
====================================

0001-any-dest.patch
-------------------
Приём TCP/UDP на произвольный IPv4-адрес и порт (target берётся из
IP-заголовка входящего пакета). Нужно потому, что пользовательский стек TUN
терминирует соединения приложений к любым адресам, а lwIP по умолчанию
принимает только пакеты, адресованные его собственным netif/портам.

Флаги (включаются в ../lwipopts.h, по умолчанию 0):

  LWIP_ANY_DEST_ACCEPT — ip4_input_accept() принимает IPv4 на любой адрес;
  LWIP_TCP_ANY_DEST    — listen-PCB с any_dest принимает любой порт,
                         target берётся из SYN (tcp_listen_any_dest());
  LWIP_UDP_ANY_DEST    — UDP без совпавшего PCB уходит в udp_any_dest_recv.

Проверка: `git apply --check patches/0001-any-dest.patch` на чистом src/
из lwIP STABLE-2_2_0_RELEASE (коммит 0a0452b2c39bdd91e252aef045c115f88f6ca773).
