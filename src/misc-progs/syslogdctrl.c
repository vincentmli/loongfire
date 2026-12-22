/* This file is part of the IPCop Firewall.
 *
 * This program is distributed under the terms of the GNU General Public
 * Licence.  See the file COPYING for details.
 *
 * Copyright (C) 2003-07-12 Robert Kerr <rkerr@go.to>
 *
 * $Id$
 *
 * Edited by the IPFire Team to change var log messages
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <regex.h>

#include "libsmooth.h"
#include "setuid.h"
#include "netutil.h"

#define ERR_ANY 1
#define ERR_SETTINGS 2    /* error in settings file */
#define ERR_ETC 3         /* error with /etc permissions */
#define ERR_CONFIG 4      /* error updating syslogd config */
#define ERR_SYSLOG 5      /* error restarting syslogd */

/* Copies /etc/syslog.conf to out and enables/disables the remote logging
 * line ("*.* @host" or "*.* @@host" for TCP) */
static int write_config(FILE *out, int enable, const char *hostname, const char *protocol)
{
   char *line = NULL;
   size_t size = 0;
   ssize_t length;
   regex_t regex;
   regmatch_t match[2];
   int newline, rc = 0;

   FILE *in = fopen("/etc/syslog.conf", "r");
   if (!in)
   {
      perror("Unable to open /etc/syslog.conf");
      return 1;
   }

   if (enable)
      rc = regcomp(&regex, "^#?(\\*\\.\\*[[:blank:]]+)@@?.+$", REG_EXTENDED);
   else
      rc = regcomp(&regex, "^#?(\\*\\.\\*[[:blank:]]+@@?.+)$", REG_EXTENDED);

   if (rc)
   {
      fprintf(stderr, "Unable to compile regular expression\n");
      fclose(in);
      return 1;
   }

   while ((length = getline(&line, &size, in)) != -1)
   {
      /* strip the newline */
      newline = (length > 0 && line[length - 1] == '\n');
      if (newline)
         line[length - 1] = '\0';

      if (regexec(&regex, line, 2, match, 0) == 0)
      {
         if (enable)
            fprintf(out, "%.*s%s%s", (int)(match[1].rm_eo - match[1].rm_so),
               line + match[1].rm_so,
               (strcmp(protocol, "tcp") == 0) ? "@@" : "@", hostname);
         else
            fprintf(out, "#%.*s", (int)(match[1].rm_eo - match[1].rm_so),
               line + match[1].rm_so);
      }
      else
         fputs(line, out);

      if (newline)
         fputc('\n', out);
   }

   if (ferror(in) || ferror(out))
      rc = 1;

   free(line);
   regfree(&regex);
   fclose(in);

   return rc;
}

int main(void)
{
   char buffer[STRING_SIZE], hostname[STRING_SIZE], protocol[STRING_SIZE];
   char varmessages[STRING_SIZE], asynclog[STRING_SIZE];
   int config_fd,rc,fd,pid;
   FILE *config;
   struct stat st;
   struct keyvalue *kv = NULL;
   memset(buffer, 0, STRING_SIZE);
   memset(hostname, 0, STRING_SIZE);
   memset(protocol, 0, STRING_SIZE);
   memset(varmessages, 0, STRING_SIZE);
   memset(asynclog, 0, STRING_SIZE);

   if (!(initsetuid()))
      exit(1);


   /* Read in and verify config */
   kv=initkeyvalues();

   if (!readkeyvalues(kv, "/var/ipfire/logging/settings"))
   {
      fprintf(stderr, "Cannot read syslog settings\n");
      exit(ERR_SETTINGS);
   }

   if (!findkey(kv, "ENABLE_REMOTELOG", buffer))
   {
      fprintf(stderr, "Cannot read ENABLE_REMOTELOG\n");
      exit(ERR_SETTINGS);
   }

   if (!findkey(kv, "REMOTELOG_ADDR", hostname))
   {
      fprintf(stderr, "Cannot read REMOTELOG_ADDR\n");
      exit(ERR_SETTINGS);
   }

   if (!findkey(kv, "REMOTELOG_PROTOCOL", protocol))
   {
      /* fall back to UDP if no protocol was given */
      strcpy(protocol, "udp");
   }

   if (strspn(hostname, VALID_FQDN) != strlen(hostname))
   {
      fprintf(stderr, "Bad REMOTELOG_ADDR: %s\n", hostname);
      exit(ERR_SETTINGS);
   }

   freekeyvalues(kv);


   /* If anyone other than root can write to /etc this would be totally
    * insecure - same if anyone other than root owns /etc, as they could
    * change the file mode to give themselves or anyone else write access. */

   if(lstat("/etc",&st))
   {
      perror("Unable to stat /etc");
      exit(ERR_ETC);
   }
   if(!S_ISDIR(st.st_mode))
   {
      fprintf(stderr, "/etc is not a directory?!\n");
      exit(ERR_ETC);
   }
   if ( st.st_uid != 0  ||  st.st_mode & S_IWOTH ||
      ((st.st_gid != 0) && (st.st_mode & S_IWGRP)) )
   {
      fprintf(stderr, "/etc is owned/writable by non-root users\n");
      exit(ERR_ETC);
   }

   /* O_CREAT with O_EXCL will make open() fail if the file already exists -
    * mostly to prevent 2 copies running at once */
   if ((config_fd = open( "/etc/syslog.conf.new", O_WRONLY|O_CREAT|O_EXCL, 0644 )) == -1 )
   {
      perror("Unable to open new config file");
      exit(ERR_CONFIG);
   }

   if (!(config = fdopen(config_fd, "w")))
   {
      perror("Unable to open new config file");
      close(config_fd);
      unlink("/etc/syslog.conf.new");
      exit(ERR_CONFIG);
   }

   /* write the new configuration, enabling remote logging if requested */
   rc = write_config(config, !strcmp(buffer,"on"), hostname, protocol);

   /* if writing the new file failed, failsafe */
   if (fclose(config) || rc)
   {
      fprintf(stderr, "Unable to write new config file\n");
      unlink("/etc/syslog.conf.new");
      exit(ERR_CONFIG);
   }

   if (rename("/etc/syslog.conf.new", "/etc/syslog.conf") == -1)
   {
      perror("Unable to replace old config file");
      unlink("/etc/syslog.conf.new");
      exit(ERR_CONFIG);
   }


   /* Get syslogd to read the new config file */
   if ((fd = open("/var/run/syslogd.pid", O_RDONLY)) == -1)
   {
      if(errno == ENOENT)
      {
         /* pid file doesn't exists.. restart syslog */
         char *args[] = { "u", "syslogd", "-m", "0", NULL };

         if((rc = run("/usr/sbin/syslogd", args)) == 0 )
            return 0;
         else
         {
            fprintf(stderr,
               "Unable to restart syslogd - returned exit code %d\n", rc);
            exit(ERR_SYSLOG);
         }
      } else {
         /* Something odd is going on, failsafe */
         perror("Unable to open pid file");
         exit(ERR_SYSLOG);
      }
   }

   memset(buffer, 0, STRING_SIZE);
   if (read(fd, buffer, STRING_SIZE - 1) == -1)
   {
      close(fd);
      perror("Couldn't read from pid file");
      exit(ERR_SYSLOG);
   }
   close(fd);
   /* strtol does sanity checks that atoi doesn't do */
   errno = 0;
   pid = (int)strtol(buffer, (char **)NULL, 10);
   if (errno || pid <= 1)
   {
      fprintf(stderr, "Bad pid value\n");
      exit(ERR_SYSLOG);
   }
   if (kill(pid, SIGHUP) == -1)
   {
      fprintf(stderr, "Unable to send SIGHUP\n");
      exit(ERR_SYSLOG);
   }

   return 0;
}
