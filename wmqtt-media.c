/* wmqtt-media - see wmqtt-media.h */
#define _GNU_SOURCE
#include "wmqtt-media.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pid_t recorder;
static time_t recStart;
static char recPath[600];

static int inPath(const char *prog)
{
	char path[2048], *save = NULL, f[700];
	snprintf(path, sizeof path, "%s", getenv("PATH") ? getenv("PATH") : "/usr/bin:/bin");
	for (char *d = strtok_r(path, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
		snprintf(f, sizeof f, "%s/%s", d, prog);
		if (!access(f, X_OK))
			return 1;
	}
	return 0;
}

const char *wm_tool(const char *const *c)
{
	for (; *c; c++)
		if (inPath(*c))
			return *c;
	return NULL;
}

static pid_t spawn(char **argv, int quiet)
{
	pid_t pid = fork();
	if (pid == 0) {
		setpgid(0, 0);	/* its own group: stopping it never touches us */
		int devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			dup2(devnull, 0);
			if (quiet) {
				dup2(devnull, 1);
				dup2(devnull, 2);
			}
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	return pid;
}

static int runWait(char **argv, int seconds)
{
	pid_t pid = spawn(argv, 1);
	if (pid < 0)
		return -1;
	int st = 0;
	for (int i = 0; i < seconds * 20; i++) {
		pid_t r = waitpid(pid, &st, WNOHANG);
		if (r == pid)
			return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
		usleep(50000);
	}
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return -1;
}

/* a private folder for recordings: $XDG_RUNTIME_DIR, or /tmp/wmqtt-voice-<uid> */
static void voiceDir(char *out, size_t n)
{
	const char *rt = getenv("XDG_RUNTIME_DIR");
	if (rt && *rt)
		snprintf(out, n, "%s/wmqtt-voice", rt);
	else
		snprintf(out, n, "/tmp/wmqtt-voice-%u", (unsigned)getuid());
	mkdir(out, 0700);
}

int wm_record_start(char *err, size_t n)
{
	static const char *rec[] = { "parecord", "pw-record", "arecord", NULL };
	char dir[500], stamp[40];
	if (recorder > 0) {
		snprintf(err, n, "already recording");
		return 0;
	}
	const char *tool = wm_tool(rec);
	if (!tool) {
		snprintf(err, n, "no recorder found: install pulseaudio-utils (parecord), pipewire (pw-record) or alsa-utils (arecord)");
		return 0;
	}
	voiceDir(dir, sizeof dir);
	time_t now = time(NULL);
	strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", localtime(&now));
	snprintf(recPath, sizeof recPath, "%s/voice-%s.wav", dir, stamp);
	char *argv[12];
	int a = 0;
	argv[a++] = (char *)tool;
	if (!strcmp(tool, "parecord")) {
		argv[a++] = "--file-format=wav";
		argv[a++] = "--channels=1";
		argv[a++] = "--rate=16000";
	} else if (!strcmp(tool, "pw-record")) {
		argv[a++] = "--channels";
		argv[a++] = "1";
		argv[a++] = "--rate";
		argv[a++] = "16000";
	} else {
		argv[a++] = "-q";
		argv[a++] = "-f";
		argv[a++] = "S16_LE";
		argv[a++] = "-r";
		argv[a++] = "16000";
		argv[a++] = "-c";
		argv[a++] = "1";
		argv[a++] = "-t";
		argv[a++] = "wav";
	}
	argv[a++] = recPath;
	argv[a] = NULL;
	recorder = spawn(argv, 1);
	if (recorder <= 0) {
		recorder = 0;
		snprintf(err, n, "cannot start %s", tool);
		return 0;
	}
	recStart = now;
	return 1;
}

int wm_recording(void)
{
	if (recorder <= 0)
		return -1;
	if (waitpid(recorder, NULL, WNOHANG) == recorder) {	/* it stopped by itself (no microphone?) */
		recorder = -recorder;
		return -1;
	}
	return (int)(time(NULL) - recStart);
}

static void stopRecorder(void)
{
	if (recorder > 0) {
		kill(recorder, SIGINT);	/* recorders finish the WAV header on SIGINT */
		for (int i = 0; i < 40 && waitpid(recorder, NULL, WNOHANG) == 0; i++)
			usleep(50000);
		kill(recorder, SIGKILL);
		waitpid(recorder, NULL, WNOHANG);
	}
	recorder = 0;
}

void wm_record_cancel(void)
{
	stopRecorder();
	if (*recPath)
		unlink(recPath);
	recPath[0] = 0;
}

int wm_record_stop(char *path, size_t n, char *err, size_t en)
{
	struct stat st;
	int had = recorder != 0;
	stopRecorder();
	if (!had || !*recPath || stat(recPath, &st) || st.st_size < 1000) {
		snprintf(err, en, "nothing was recorded (is a microphone connected?)");
		if (*recPath)
			unlink(recPath);
		recPath[0] = 0;
		return 0;
	}
	/* compress: Opus at 24 kbit/s is about 3 KB a second instead of 32 */
	char ogg[620];
	snprintf(ogg, sizeof ogg, "%.*s.ogg", (int)(strlen(recPath) - 4), recPath);
	int ok = 0;
	if (inPath("opusenc")) {
		char *argv[] = { "opusenc", "--quiet", "--bitrate", "24", recPath, ogg, NULL };
		ok = runWait(argv, 60) == 0;
	} else if (inPath("ffmpeg")) {
		char *argv[] = { "ffmpeg", "-loglevel", "error", "-y", "-i", recPath, "-c:a", "libopus", "-b:a", "24k", ogg, NULL };
		ok = runWait(argv, 60) == 0;
	}
	if (ok && !stat(ogg, &st) && st.st_size > 0) {
		unlink(recPath);
		snprintf(path, n, "%s", ogg);
	} else
		snprintf(path, n, "%s", recPath);
	recPath[0] = 0;
	return 1;
}

int wm_is_voice(const char *path)
{
	const char *base = path ? strrchr(path, '/') : NULL;
	base = base ? base + 1 : path;
	if (!base)
		return 0;
	const char *dash = strstr(base, "voice-");	/* files arrive as <id>-voice-....ogg */
	const char *dot = strrchr(base, '.');
	return dash && dot && (!strcasecmp(dot, ".ogg") || !strcasecmp(dot, ".opus") || !strcasecmp(dot, ".wav"));
}

pid_t wm_play(const char *path, char *err, size_t n)
{
	const char *dot = strrchr(path, '.');
	int wav = dot && !strcasecmp(dot, ".wav");
	/* pw-play and paplay read Ogg Opus through libsndfile; aplay only WAV */
	static const char *any[] = { "pw-play", "paplay", "mpv", "ffplay", NULL };
	static const char *wavOnly[] = { "pw-play", "paplay", "aplay", "mpv", "ffplay", NULL };
	const char *tool = getenv("WMQTT_PLAYER") ? getenv("WMQTT_PLAYER") : wm_tool(wav ? wavOnly : any);
	if (!tool) {
		snprintf(err, n, "no player found: install pipewire (pw-play), pulseaudio-utils (paplay) or mpv");
		return 0;
	}
	char *argv[8];
	int a = 0;
	argv[a++] = (char *)tool;
	if (!strcmp(tool, "mpv")) {
		argv[a++] = "--no-video";
		argv[a++] = "--really-quiet";
	} else if (!strcmp(tool, "ffplay")) {
		argv[a++] = "-nodisp";
		argv[a++] = "-autoexit";
		argv[a++] = "-loglevel";
		argv[a++] = "quiet";
	} else if (!strcmp(tool, "aplay"))
		argv[a++] = "-q";
	argv[a++] = (char *)path;
	argv[a] = NULL;
	pid_t pid = spawn(argv, 1);
	if (pid <= 0)
		snprintf(err, n, "cannot start %s", tool);
	return pid > 0 ? pid : 0;
}
