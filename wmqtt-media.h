/* wmqtt-media - voice notes and playback for the WMQtt clients.
 * Recording and playing are done by programs that are usually installed
 * already: parecord / pw-record / arecord, opusenc or ffmpeg, and
 * pw-play / paplay / mpv / ffplay / aplay.  Nothing goes through a shell. */
#ifndef WMQTT_MEDIA_H
#define WMQTT_MEDIA_H
#include <stddef.h>
#include <sys/types.h>

#define VOICE_MAX 120		/* seconds; recording stops by itself after this */

int wm_record_start(char *err, size_t n);		/* 1 when recording */
int wm_recording(void);					/* seconds so far, or -1 */
int wm_record_stop(char *path, size_t n, char *err, size_t en);	/* the finished file (.ogg, or .wav without an encoder) */
void wm_record_cancel(void);
pid_t wm_play(const char *path, char *err, size_t n);	/* starts playing; 0 when nothing can play it */
int wm_is_voice(const char *path);			/* a voice note: voice-*.ogg / .opus / .wav */
const char *wm_tool(const char *const *candidates);	/* the first installed program of a list */
#endif
