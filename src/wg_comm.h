/*
 * Copyright (C) 2024 Chunghan.Yi(chunghan.yi@gmail.com)
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef _WG_COMM_H_
#define _WG_COMM_H_

#include <errno.h>
#include "wireguard.h"
#include "lwip_h/ip_addr.h"
#ifdef WG_AUTOCONNECT
#include "wg_config.h"
#endif

/*
 * duration of the timeout used with the select calls*/
#define SELECT_DELAY_SEC 2
#define SELECT_DELAY_USEC 0

#define TUN_MTU_DEFAULT 1420
#define MESSAGE_MAX_LENGTH 1500

#define MAC_ADDR_LEN 6
#define SERIAL_NUMBER_LEN 128
#define ALLOWED_IPS_LEN 512

struct wgallowedip {
	uint16_t family;
	union {
		struct in_addr ip4;
		struct in6_addr ip6;
	};
	uint8_t cidr;
	struct wgallowedip *next_allowedip;
};

/* arguments for the comm_tun and comm_socket threads */
struct comm_args {
    int sockfd;
    int tunfd;
    struct wireguard_device *device;
};

#ifdef WG_AUTO_CONNECT
#define HELLO                        0
#define PING                         1
#define PONG                         2
#define OK                           3
#define NOK                          4
#define BYE                          5
#define EXIST                        6
#define SEND_VPN_INFORMATION         7
#define SEND_VPN_INFORMATION_AGAIN   8
#define START_VPN                    9
#define START_VPN_AGAIN              10

typedef struct ac_message {
	int type;                                // 4 byte : message type
	uint8_t mac_addr[6];                     // 6 bytes : MAC address
	struct in_addr vpnIP;                    // 4 bytes : vpn IP address (IPv4) - AC server vpn IP
	struct in_addr vpnNetmask;               // 4 bytes : vpn subnet mask (IPv4)
	uint8_t public_key[WG_KEY_LEN_BASE64];   // 45 bytes : curve25519 public key
	struct in_addr epIP;                     // 4 bytes : my endpoint IP address (IPv4)
	uint16_t epPort;                         // 2 bytes : my endpoint port
	uint8_t allowed_ips[256];                // 256 bytes : my allowed ips(networks)
	struct in_addr clientIP;                 // 4 bytes : AC client vpn IP address (IPv4)
}  __attribute__ ((packed))
ac_message_t;
#endif

int start_vpn();
int create_socket(void);
#ifdef WG_AUTO_CONNECT
int create_loopback_socket(void);
void wait_start_vpn(void);
void *recv_ac_vpninfo(void *argument);
#endif

#endif /*_WG_COMM_H_*/
