/* **********************************************************
 * Copyright (c) 2026 Google, Inc.  All rights reserved.
 * **********************************************************/

/*
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * * Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 *
 * * Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 *
 * * Neither the name of Google, Inc. nor the names of its contributors may be
 *   used to endorse or promote products derived from this software without
 *   specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL GOOGLE, INC. OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

/*
 * A process-wide signal blocked in the thread the kernel picks is rerouted by DR to a
 * thread where it is unblocked (i#2311): each signal must reach the app once.  The
 * main thread blocks it and sends it; under DR the kernel usually delivers it to the
 * main thread, so nearly every one is rerouted, here to one of several threads.
 */

#include "configure.h"
#ifndef UNIX
#    error UNIX-only
#endif
#include "tools.h"
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#define NUM_THREADS 4
#define NUM_SIGNALS 100

static volatile int count;
static volatile int done;
static volatile int ready;

static void
handler(int sig)
{
    __atomic_add_fetch(&count, 1, __ATOMIC_SEQ_CST);
}

static void
sleep_ms(int ms)
{
    struct timespec ts = { 0, ms * 1000000L };
    nanosleep(&ts, NULL);
}

static void *
thread_routine(void *arg)
{
    __atomic_add_fetch(&ready, 1, __ATOMIC_SEQ_CST);
    while (!__atomic_load_n(&done, __ATOMIC_SEQ_CST))
        sleep_ms(10);
    return NULL;
}

int
main(int argc, char **argv)
{
    struct sigaction act = { 0 };
    act.sa_handler = handler;
    sigaction(SIGUSR1, &act, NULL);

    pthread_t threads[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        if (pthread_create(&threads[i], NULL, thread_routine, NULL) != 0) {
            print("failed to create thread\n");
            return 1;
        }
    }
    /* Blocked here after the threads start, so they keep it unblocked.  Until they
     * run, their mask still blocks it (pthread_create blocks all signals around the
     * clone).
     */
    while (__atomic_load_n(&ready, __ATOMIC_SEQ_CST) < NUM_THREADS)
        sleep_ms(1);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);

    for (int i = 0; i < NUM_SIGNALS; i++) {
        kill(getpid(), SIGUSR1);
        /* Wait for this one to be taken, so none merge while pending. */
        for (int ms = 0; ms < 10000 && __atomic_load_n(&count, __ATOMIC_SEQ_CST) <= i;
             ms++)
            sleep_ms(1);
    }
    /* Give extra copies time to arrive. */
    sleep_ms(200);
    print("count %d of %d\n", __atomic_load_n(&count, __ATOMIC_SEQ_CST), NUM_SIGNALS);

    __atomic_store_n(&done, 1, __ATOMIC_SEQ_CST);
    for (int i = 0; i < NUM_THREADS; i++)
        pthread_join(threads[i], NULL);
    print("all done\n");
    return 0;
}
