#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <stdatomic.h>
#include <sched.h>

#include "random.h"

static volatile sig_atomic_t running = 1;
static atomic_int running_count = 0;
static struct timespec t0;

static void handle_signal(int sig)
{
    (void) sig;
    running = 0;
}

struct thread_arg {
    int id;
    long step_size_ms;
    const struct Seqs *seq;
};

struct logger_arg {
    int size;
    long sample_ms;
    const char *path;
};

static long diff_ns(const struct timespec *start, const struct timespec *now)
{
    return (now->tv_sec - start->tv_sec) * 1000000000L
         + (now->tv_nsec - start->tv_nsec);
}

static double elapsed_sec(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return diff_ns(&t0, &now) / 1e9;
}

static void interruptible_sleep(useconds_t total_us)
{
    const useconds_t quantum_us = 50000;
    while (running && total_us > 0) {
        useconds_t chunk = total_us < quantum_us ? total_us : quantum_us;
        usleep(chunk);
        total_us -= chunk;
    }
}

static void *thread_fn(void *arg)
{
    struct thread_arg *targ = arg;
    int id = targ->id;
    const struct Seqs *seq = targ->seq;
    long step_size_ns = targ->step_size_ms * 1000000L;
    int step = 0;

    while (running) {
        if (id < seq->exec_seq[step]) {
            atomic_fetch_add(&running_count, 1);

            struct timespec start, now;
            clock_gettime(CLOCK_MONOTONIC, &start);
            do {
                clock_gettime(CLOCK_MONOTONIC, &now);
            } while (running && diff_ns(&start, &now) < step_size_ns);

            atomic_fetch_sub(&running_count, 1);
            step = (step + 1) % SEQ_LEN;
        } else {
            int skip = seq->sleep_seq[id][step];
            useconds_t t = (useconds_t) (skip * targ->step_size_ms * 1000L);
            step = (step + skip) % SEQ_LEN;
            interruptible_sleep(t);
        }
    }

    return NULL;
}

static void *logger_fn(void *arg)
{
    struct logger_arg *larg = arg;
    FILE *f = fopen(larg->path, "w");
    if (!f) {
        perror("fopen");
        return NULL;
    }
    fprintf(f, "elapsed_sec,all_threads,running_threads\n");

    while (running) {
        fprintf(f, "%.3f,%d,%d\n", elapsed_sec(), larg->size,
                atomic_load(&running_count));
        fflush(f);
        usleep(larg->sample_ms * 1000L);
    }

    fclose(f);
    return NULL;
}

int main(int argc, char **argv)
{
    int seed = (argc > 1) ? atoi(argv[1]) : 64;
    int size = (argc > 2) ? atoi(argv[2]) : 8;
    int stddev = (argc > 3) ? atoi(argv[3]) : 1;
    long step_size_ms = (argc > 4) ? atol(argv[4]) : 100;
    double duration_sec = (argc > 5) ? atof(argv[5]) : 20.0;
    const char *csv_path = (argc > 6) ? argv[6] : "trace.csv";

    clock_gettime(CLOCK_MONOTONIC, &t0);

    struct Seqs *seq = init(seed, size, stddev);

    pthread_t *threads = malloc(size * sizeof(pthread_t));
    struct thread_arg *args = malloc(size * sizeof(struct thread_arg));

    long ncpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpus < 1)
        ncpus = 1;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    for (int i = 0; i < size; i++) {
        args[i].id = i;
        args[i].step_size_ms = step_size_ms;
        args[i].seq = seq;
        pthread_create(&threads[i], NULL, thread_fn, &args[i]);

        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(i % ncpus, &cpuset);
        pthread_setaffinity_np(threads[i], sizeof(cpuset), &cpuset);
    }

    pthread_t logger;
    struct logger_arg larg = { .size = size, .sample_ms = 20, .path = csv_path };
    pthread_create(&logger, NULL, logger_fn, &larg);

    if (duration_sec > 0) {
        interruptible_sleep((useconds_t) (duration_sec * 1e6));
        running = 0;
    } else {
        while (running)
            pause();
    }

    for (int i = 0; i < size; i++)
        pthread_join(threads[i], NULL);
    pthread_join(logger, NULL);

    free(threads);
    free(args);

    return 0;
}
