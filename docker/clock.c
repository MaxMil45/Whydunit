// Moves the clock five years ahead for every program that asks the C library for the
// time. Only the date changes: timers and measured durations keep their real speed.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <semaphore.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define AHEAD (5 * 365 * 24 * 60 * 60L)

int clock_gettime(clockid_t id, struct timespec *now) {
  int failed = syscall(SYS_clock_gettime, id, now);
  if (!failed && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE || id == CLOCK_TAI)) now->tv_sec += AHEAD;
  return failed;
}

int gettimeofday(struct timeval *restrict now, void *restrict zone) {
  int failed = syscall(SYS_gettimeofday, now, zone);
  if (!failed) now->tv_sec += AHEAD;
  return failed;
}

time_t time(time_t *copy) {
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  if (copy) *copy = now.tv_sec;
  return now.tv_sec;
}

int timespec_get(struct timespec *now, int base) {
  if (base != TIME_UTC) return 0;
  return clock_gettime(CLOCK_REALTIME, now) ? 0 : base;
}

// The kernel still keeps the real time, so waiting until a moment on the moved clock
// would take five years. Such a moment is far beyond any other a program waits for.
static struct timespec real(const struct timespec *until) {
  struct timespec now, moment = *until;
  syscall(SYS_clock_gettime, CLOCK_REALTIME, &now);
  if (moment.tv_sec > now.tv_sec + AHEAD / 2) moment.tv_sec -= AHEAD;
  return moment;
}

int pthread_cond_timedwait(pthread_cond_t *restrict c, pthread_mutex_t *restrict m, const struct timespec *restrict until) {
  int (*next)(pthread_cond_t *, pthread_mutex_t *, const struct timespec *) = dlsym(RTLD_NEXT, "pthread_cond_timedwait");
  struct timespec moment = real(until);
  return next(c, m, &moment);
}

int pthread_mutex_timedlock(pthread_mutex_t *restrict m, const struct timespec *restrict until) {
  int (*next)(pthread_mutex_t *, const struct timespec *) = dlsym(RTLD_NEXT, "pthread_mutex_timedlock");
  struct timespec moment = real(until);
  return next(m, &moment);
}

int sem_timedwait(sem_t *restrict s, const struct timespec *restrict until) {
  int (*next)(sem_t *, const struct timespec *) = dlsym(RTLD_NEXT, "sem_timedwait");
  struct timespec moment = real(until);
  return next(s, &moment);
}
