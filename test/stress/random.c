#include "random.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

double gaussian_cdf(double x, double mean, double stddev)
{
    double z = (x - mean) / (stddev * sqrt(2.0));

    return 0.5 * (1.0 + erf(z));
}

double gaussian_area(double a, double b,
                     double mean, double stddev)
{
    return gaussian_cdf(b, mean, stddev)
         - gaussian_cdf(a, mean, stddev);
}

int uniform_random(int start, int end)
{
    return start + rand() % (end - start + 1);
}

double uniform_cont(void)
{
    return (rand() + 1.0) / ((double)RAND_MAX + 2.0);
}

double gaussian_random(double mean, double stddev)
{
    double u1 = uniform_cont();
    double u2 = uniform_cont();

    double z = sqrt(-2.0 * log(u1)) * cos(2.0 * M_PI * u2);

    return mean + z * stddev;
}

double bounded_gaussian(int mean, int stddev, int min, int max)
{
    double value;
    do {
        value = gaussian_random(mean, stddev);
    } while (value < min || value > max);

    return value;
}

struct Seqs *init(int seed, int size, int stddev)
{
    srand(seed);

    int *exec_seq = malloc(SEQ_LEN * sizeof(int));
    exec_seq[0] = uniform_random(1, size);
    for (int i = 1; i < SEQ_LEN; i++)
        exec_seq[i] = (int) bounded_gaussian(exec_seq[i - 1], stddev, 1, size);

    int **sleep_seq = malloc(size * sizeof(int *));
    for (int i = 0; i < size; i++)
        sleep_seq[i] = malloc(SEQ_LEN * sizeof(int));

    for (int i = 0; i < size; i++) {
        for (int j = 0; j < SEQ_LEN; j++) {
            int next_alive = SEQ_LEN; /* not reactivated anywhere in this cycle */
            for (int k = 0; k < SEQ_LEN; k++) {
                if (exec_seq[(j + k) % SEQ_LEN] > i) {
                    next_alive = k;
                    break;
                }
            }
            sleep_seq[i][j] = next_alive;
        }
    }

    struct Seqs *seq = malloc(sizeof(struct Seqs));
    seq->exec_seq = exec_seq;
    seq->sleep_seq = sleep_seq;
    return seq;
}

void print_seqs(const struct Seqs *seq, int size)
{
    printf("exec_seq (step -> active count), SEQ_LEN=%d:\n", SEQ_LEN);
    for (int step = 0; step < SEQ_LEN; step++)
        printf("  step %2d: %d\n", step, seq->exec_seq[step]);

    printf("\nsleep_seq (thread id x step -> steps until next active):\n");
    printf("%8s", "id\\step");
    for (int step = 0; step < SEQ_LEN; step++)
        printf(" %3d", step);
    printf("\n");

    for (int id = 0; id < size; id++) {
        printf("%8d", id);
        for (int step = 0; step < SEQ_LEN; step++)
            printf(" %3d", seq->sleep_seq[id][step]);
        printf("\n");
    }
}
