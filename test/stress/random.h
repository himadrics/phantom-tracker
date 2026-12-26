#ifndef RANDOM_H
#define RANDOM_H

#define SEQ_LEN 64

struct Seqs {
    int *exec_seq;
    int **sleep_seq;
};

struct Seqs *init(int seed, int size, int stddev);
void print_seqs(const struct Seqs *seq, int size);

#endif /* RANDOM_H */
