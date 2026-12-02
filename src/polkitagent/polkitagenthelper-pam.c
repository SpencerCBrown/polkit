/*
 * Copyright (C) 2008, 2010 Red Hat, Inc.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General
 * Public License along with this library; if not, write to the
 * Free Software Foundation, Inc., 59 Temple Place, Suite 330,
 * Boston, MA 02111-1307, USA.
 *
 * Author: David Zeuthen <davidz@redhat.com>
 */

#include "polkitagenthelperprivate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <syslog.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <security/pam_appl.h>

#include <polkit/polkit.h>

#ifndef SO_PEERPIDFD
#  if defined(__parisc__)
#    define SO_PEERPIDFD 0x404B
#  elif defined(__sparc__)
#    define SO_PEERPIDFD 0x0056
#  elif defined(__linux__)
#    define SO_PEERPIDFD 77
#  endif
#endif

static int conversation_function (int n, const struct pam_message **msg, struct pam_response **resp, void *data);

static void
send_to_helper (const gchar *str1,
                const gchar *str2)
{
  char *escaped;
  char *tmp2;
  size_t len2;

  tmp2 = g_strdup(str2);
  g_assert (tmp2 != NULL);
  len2 = strlen(tmp2);
#ifdef PAH_DEBUG
  fprintf (stderr, "polkit-agent-helper-1: writing `%s ' to stdout\n", str1);
#endif /* PAH_DEBUG */
  fprintf (stdout, "%s ", str1);

  if (len2 > 0 && tmp2[len2 - 1] == '\n')
    tmp2[len2 - 1] = '\0';
  escaped = g_strescape (tmp2, NULL);
#ifdef PAH_DEBUG
  fprintf (stderr, "polkit-agent-helper-1: writing `%s' to stdout\n", escaped);
#endif /* PAH_DEBUG */
  fprintf (stdout, "%s", escaped);
#ifdef PAH_DEBUG
  fprintf (stderr, "polkit-agent-helper-1: writing newline to stdout\n");
#endif /* PAH_DEBUG */
  fputc ('\n', stdout);
#ifdef PAH_DEBUG
  fprintf (stderr, "polkit-agent-helper-1: flushing stdout\n");
#endif /* PAH_DEBUG */
  fflush (stdout);

  g_free (escaped);
  g_free (tmp2);
}

/*
 * Parallel fingerprint + password authentication.
 *
 * A PAM transaction is strictly sequential, so a stack with pam_fprintd before pam_unix makes
 * the agent's password field useless until the fingerprint step gives up. Instead, when the
 * "polkit-1-fingerprint" service exists, run two transactions in child processes:
 *   - "polkit-1" (password) talks to the agent normally and owns stdin;
 *   - "polkit-1-fingerprint" may only send messages (stdin is /dev/null, prompts are refused).
 * The first child to authenticate wins and the other is killed. A failed password attempt
 * fails the whole authentication (as before); a failed fingerprint leaves the password usable.
 * Only the parent talks to polkitd, exactly as the unpatched helper does.
 */
#define PAM_FINGERPRINT_CONF "/etc/pam.d/polkit-1-fingerprint"

/* 0 authenticated, 2 authentication failed, 1 other error */
static int
authenticate (const char *service, const char *user_to_auth, gboolean interactive)
{
  struct pam_conv conv = { conversation_function, GINT_TO_POINTER (interactive) };
  pam_handle_t *pam_h = NULL;
  const void *authed_user;
  int rc, ret = 1;

  rc = pam_start (service, user_to_auth, &conv, &pam_h);
  if (rc != PAM_SUCCESS)
    {
      fprintf (stderr, "polkit-agent-helper-1: pam_start(%s) failed: %s\n", service, pam_strerror (pam_h, rc));
      goto out;
    }
  rc = pam_set_item (pam_h, PAM_RUSER, user_to_auth);
  if (rc != PAM_SUCCESS)
    {
      fprintf (stderr, "polkit-agent-helper-1: pam_set_item failed: %s\n", pam_strerror (pam_h, rc));
      goto out;
    }
  rc = pam_authenticate (pam_h, 0);
  if (rc != PAM_SUCCESS)
    {
      fprintf (stderr, "polkit-agent-helper-1: pam_authenticate(%s) failed: %s\n", service, pam_strerror (pam_h, rc));
      /* if run via systemd socket, failed authentication won't taint the system using SuccessExitStatus=2*/
      ret = 2;
      goto out;
    }
  rc = pam_acct_mgmt (pam_h, 0);
  if (rc != PAM_SUCCESS)
    {
      fprintf (stderr, "polkit-agent-helper-1: pam_acct_mgmt failed: %s\n", pam_strerror (pam_h, rc));
      goto out;
    }
  rc = pam_get_item (pam_h, PAM_USER, &authed_user);
  if (rc != PAM_SUCCESS)
    {
      fprintf (stderr, "polkit-agent-helper-1: pam_get_item failed: %s\n", pam_strerror (pam_h, rc));
      goto out;
    }
  if (strcmp (authed_user, user_to_auth) != 0)
    {
      fprintf (stderr, "polkit-agent-helper-1: Tried to auth user '%s' but we got auth for user '%s' instead",
               user_to_auth, (const char *) authed_user);
      goto out;
    }
  ret = 0;
out:
  if (pam_h != NULL)
    pam_end (pam_h, rc);
  return ret;
}

static pid_t
spawn_authenticate (const char *service, const char *user_to_auth, gboolean interactive)
{
  pid_t parent = getpid ();
  pid_t pid;

  fflush (stdout);
  fflush (stderr);
  pid = fork ();
  if (pid != 0)
    return pid;

  /* child: die with the parent (the agent kills the helper on cancel) */
  if (prctl (PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid () != parent)
    _exit (1);
  if (!interactive)
    {
      int fd = open ("/dev/null", O_RDONLY | O_CLOEXEC);
      if (fd < 0 || dup2 (fd, STDIN_FILENO) < 0)
        _exit (1);
      close (fd);
    }
  _exit (authenticate (service, user_to_auth, interactive));
}

static int
exit_code (int status)
{
  return WIFEXITED (status) ? WEXITSTATUS (status) : 1;
}

static void
stop_child (pid_t pid)
{
  if (pid <= 0)
    return;
  kill (pid, SIGKILL);
  while (waitpid (pid, NULL, 0) < 0 && errno == EINTR)
    ;
}

static int
authenticate_parallel (const char *user_to_auth)
{
  pid_t pw, fp;
  int status;

  pw = spawn_authenticate ("polkit-1", user_to_auth, TRUE);
  if (pw < 0)
    return 1;
  fp = spawn_authenticate ("polkit-1-fingerprint", user_to_auth, FALSE);
  if (fp < 0)
    fp = 0;                     /* no fingerprint child: just the password */

  for (;;)
    {
      pid_t done = waitpid (-1, &status, 0);
      if (done < 0)
        {
          if (errno == EINTR)
            continue;
          stop_child (pw);
          stop_child (fp);
          return 1;
        }
      if (done == fp)
        {
          fp = 0;
          if (exit_code (status) == 0)
            {
              stop_child (pw);
              return 0;
            }
          /* fingerprint gave up (no match, no prints, no reader): keep waiting for the password */
        }
      else if (done == pw)
        {
          stop_child (fp);
          return exit_code (status);
        }
    }
}

int
main (int argc, char *argv[])
{
  int rc;
  int pidfd = -1;
  int uid = -1;
  int errval = 1;
  const char *user_to_auth;
  char *user_to_auth_free = NULL;
  char *cookie = NULL;
  pam_handle_t *pam_h;

  rc = 0;
  pam_h = NULL;

  char *lang = getenv("LANG");
  char *language = getenv("LANGUAGE");
  char *lc_messages = getenv("LC_MESSAGES");

  /* clear the entire environment to avoid attacks using with libraries honoring environment variables */
  if (_polkit_clearenv () != 0)
    goto error;

  /* set a minimal environment */
  setenv ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);

  if(lang)
      setenv("LANG",lang,0);
  if(language)
      setenv("LANGUAGE",language,0);
  if(lc_messages)
      setenv("LC_MESSAGES",lc_messages,0);

  /* check that we are setuid root */
  if (geteuid () != 0)
    {
      gchar *s;

      fprintf (stderr, "polkit-agent-helper-1: needs to be setuid root\n");

      /* Special-case a very common error triggered in jhbuild setups */
      s = g_strdup_printf ("Incorrect permissions on %s (needs to be setuid root)", argv[0]);
      send_to_helper ("PAM_ERROR_MSG", s);
      g_free (s);
      goto error;
    }

  openlog ("polkit-agent-helper-1", LOG_CONS | LOG_PID, LOG_AUTHPRIV);

  /* check for correct invocation */
  if (!(argc == 2 || argc == 3))
    {
      syslog (LOG_NOTICE, "inappropriate use of helper, wrong number of arguments [uid=%d]", getuid ());
      fprintf (stderr, "polkit-agent-helper-1: wrong number of arguments. This incident has been logged.\n");
      goto error;
    }

#ifdef SO_PEERPIDFD
  /* We are socket activated and the socket has been set up as stdio/stdout, read user from it */
  if (argv[1] != NULL && strcmp (argv[1], "--socket-activated") == 0)
    {
      socklen_t socklen = sizeof(int);
#ifdef SO_PEERCRED
      struct ucred ucred;
#endif

      user_to_auth_free = read_cookie (argc, argv);
      if (!user_to_auth_free)
        goto error;
      user_to_auth = user_to_auth_free;

      rc = getsockopt(STDIN_FILENO, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &socklen);
      if (rc < 0)
        {
          if (errno == ENOPROTOOPT || errno == ENODATA)
            {
              syslog (LOG_ERR, "Pidfd not supported on this platform, disable polkit-agent-helper.socket and use setuid helper");
              fprintf (stderr, "polkit-agent-helper-1: pidfd not supported on this platform, disable polkit-agent-helper.socket and use setuid helper.\n");
            }
          if (errno == EINVAL)
            {
              syslog (LOG_ERR, "Caller already exited, unable to get pidfd");
              fprintf (stderr, "polkit-agent-helper-1: caller already exited, unable to get pidfd.\n");
            }

          goto error;
        }

#ifdef SO_PEERCRED
      socklen = sizeof(ucred);
      rc = getsockopt(STDIN_FILENO, SOL_SOCKET, SO_PEERCRED, &ucred, &socklen);
#else
      rc = -1;
#endif
      if (rc < 0)
        {
          syslog (LOG_ERR, "Unable to get credentials from socket");
          fprintf (stderr, "polkit-agent-helper-1: unable to get credentials from socket.\n");
          goto error;
        }

#ifdef SO_PEERCRED
      uid = ucred.uid;
#endif
    }
  else
#endif
    user_to_auth = argv[1];

  cookie = read_cookie (argc, argv);
  if (!cookie)
    goto error;

  if (getuid () != 0)
    {
      /* check we're running with a non-tty stdin */
      if (isatty (STDIN_FILENO) != 0)
        {
          syslog (LOG_NOTICE, "inappropriate use of helper, stdin is a tty [uid=%d]", getuid ());
          fprintf (stderr, "polkit-agent-helper-1: inappropriate use of helper, stdin is a tty. This incident has been logged.\n");
          goto error;
        }
    }

#ifdef PAH_DEBUG
  fprintf (stderr, "polkit-agent-helper-1: user to auth is '%s'.\n", user_to_auth);
#endif /* PAH_DEBUG */

  if (access (PAM_FINGERPRINT_CONF, F_OK) == 0)
    {
      /* run the password stack and the fingerprint stack side by side; first success wins */
      errval = authenticate_parallel (user_to_auth);
      if (errval != 0)
        goto error;
    }
  else
    {
      errval = authenticate ("polkit-1", user_to_auth, TRUE);
      if (errval != 0)
        goto error;
    }
  errval = 1;

#ifdef PAH_DEBUG
  fprintf (stderr, "polkit-agent-helper-1: sending D-Bus message to PolicyKit daemon\n");
#endif /* PAH_DEBUG */

  /* now send a D-Bus message to the PolicyKit daemon that
   * includes a) the cookie; b) the user we authenticated;
   * c) the pidfd and uid of the caller, if socket-activated
   */
  if (!send_dbus_message (cookie, user_to_auth, pidfd, uid))
    {
#ifdef PAH_DEBUG
      fprintf (stderr, "polkit-agent-helper-1: error sending D-Bus message to PolicyKit daemon\n");
#endif /* PAH_DEBUG */
      goto error;
    }

  free (cookie);
  free (user_to_auth_free);
  if (pidfd >= 0)
    close (pidfd);

#ifdef PAH_DEBUG
  fprintf (stderr, "polkit-agent-helper-1: successfully sent D-Bus message to PolicyKit daemon\n");
#endif /* PAH_DEBUG */

  fprintf (stdout, "SUCCESS\n");
  flush_and_wait();
  return 0;

error:
  free (cookie);
  free (user_to_auth_free);
  if (pidfd >= 0)
    close (pidfd);
  if (pam_h != NULL)
    pam_end (pam_h, rc);

  fprintf (stdout, "FAILURE\n");
  flush_and_wait();
  return errval;
}

static int
conversation_function (int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
  struct pam_response *aresp;
  char buf[PAM_MAX_RESP_SIZE];
  int i;

  gboolean interactive = GPOINTER_TO_INT (data);

  if (n <= 0 || n > PAM_MAX_NUM_MSG)
    return PAM_CONV_ERR;

  if ((aresp = calloc(n, sizeof *aresp)) == NULL)
    return PAM_BUF_ERR;

  for (i = 0; i < n; ++i)
    {
      aresp[i].resp_retcode = 0;
      aresp[i].resp = NULL;
      switch (msg[i]->msg_style)
        {

        case PAM_PROMPT_ECHO_OFF:
          if (!interactive)
            goto error;         /* the fingerprint stack must never ask for input */
          send_to_helper ("PAM_PROMPT_ECHO_OFF", msg[i]->msg);
          goto conv1;

        case PAM_PROMPT_ECHO_ON:
          if (!interactive)
            goto error;
          send_to_helper ("PAM_PROMPT_ECHO_ON", msg[i]->msg);

        conv1:
          if (fgets (buf, sizeof buf, stdin) == NULL)
            goto error;

          if (strlen (buf) > 0 &&
              buf[strlen (buf) - 1] == '\n')
            buf[strlen (buf) - 1] = '\0';

          aresp[i].resp = strdup (buf);
          if (aresp[i].resp == NULL)
            goto error;
          break;

        case PAM_ERROR_MSG:
          send_to_helper ("PAM_ERROR_MSG", msg[i]->msg);
          break;

        case PAM_TEXT_INFO:
          send_to_helper ("PAM_TEXT_INFO", msg[i]->msg);
          break;

        default:
          goto error;
        }
    }

  *resp = aresp;
  return PAM_SUCCESS;

error:

  for (i = 0; i < n; ++i)
    {
      if (aresp[i].resp != NULL) {
        memset (aresp[i].resp, 0, strlen(aresp[i].resp));
        free (aresp[i].resp);
      }
    }
  memset (aresp, 0, n * sizeof *aresp);
  free (aresp);
  *resp = NULL;
  return PAM_CONV_ERR;
}
