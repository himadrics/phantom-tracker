CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra
LDLIBS ?= -lm -lpthread

TARGET = stress
SRCS = stress.c random.c

SEED ?= 64
SIZE ?= 64
STD ?= 1
STEP1 ?= 1000
STEP2 ?= 200
DURATION ?= 20

.PHONY: all clean graph

all: $(TARGET)

$(TARGET): $(SRCS) random.h
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

graph: $(TARGET)
	./$(TARGET) $(SEED) $(SIZE) $(STD) $(STEP1) $(DURATION) trace_$(STEP1)ms.csv
	./$(TARGET) $(SEED) $(SIZE) $(STD) $(STEP2) $(DURATION) trace_$(STEP2)ms.csv
	python3 plot_running_threads.py trace_$(STEP1)ms.png \
		trace_$(STEP1)ms.csv "Step size = $(STEP1) ms (size=$(SIZE), std=$(STD))"
	python3 plot_running_threads.py trace_$(STEP2)ms.png \
		trace_$(STEP2)ms.csv "Step size = $(STEP2) ms (size=$(SIZE), std=$(STD))"

clean:
	rm -f $(TARGET) trace.csv trace_*.csv trace*.png
