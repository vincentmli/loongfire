#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/types.h>
#include <fcntl.h>
#include <ctype.h>
#include "setuid.h"

static int is_valid_address(const char* address) {
	if (strlen(address) != 17)
		return 0;

	for (int i = 0; i < 17; i++) {
		if (i % 3 == 2) {
			if (address[i] != ':')
				return 0;
		} else if (!isxdigit(address[i])) {
			return 0;
		}
	}

	return 1;
}

int main(int argc, char *argv[]){
	if ( argc < 2 ){
		printf("invalid parameter(s)\n");
		return(1);
	}

	if (!(initsetuid()))
		exit(1);

	if (strcmp(argv[1], "start") == 0){
		run_initscript("hostapd", "start", 0);
	}else if (strcmp(argv[1], "stop") == 0){
		run_initscript("hostapd", "stop", 0);
	}else if (strcmp(argv[1], "restart") == 0){
		run_initscript("hostapd", "restart", 0);
	}else if (strcmp(argv[1], "status") == 0){
		run_initscript("hostapd", "status", 0);
	}else if (strcmp(argv[1], "disconnect") == 0){
		if (argc != 3 || !is_valid_address(argv[2])) {
			printf("invalid address\n");
			return(1);
		}

		// Deauthenticate the client so that it has to connect again
		char* args[] = { "-p", "/var/run/hostapd", "deauthenticate", argv[2], NULL };

		return run("/usr/bin/hostapd_cli", args);
	}else{
		printf("invalid parameter(s)\n");
		return(1);
	}

	return 0;
}
