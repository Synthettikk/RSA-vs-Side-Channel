# Makefile du projet RSA-vs-Side-Channel
#
#   make          compile le benchmark (build/main) et les tests (build/tests)
#   make test     compile puis lance les tests
#   make bench    lance le benchmark et écrit results.csv
#   make plot     trace rsa_times.png à partir de results.csv
#   make clean    supprime build/
#
# Options en ligne de commande : make OPT=-O2   ou   make CC=clang

CC       = gcc

# -O0 par défaut : aucune optimisation qui réécrirait le code défensif.
# Ce n'est pas une garantie de temps constant : voir le README.
OPT      = -O0
CFLAGS   = -std=gnu11 -Wall -Wextra -g $(OPT)

# -MMD -MP : gcc écrit pour chaque .o un fichier .d qui liste les .h utilisés,
# pour qu'une modification d'un header recompile les bons fichiers.
CPPFLAGS = -Iincludes -MMD -MP
LDLIBS   = -lgmp

BUILD    = build

# La « bibliothèque » : tout src/ sauf main.c, qui contient le main du benchmark
LIB_SRC  = $(filter-out src/main.c, $(wildcard src/*.c))
LIB_OBJ  = $(patsubst src/%.c, $(BUILD)/%.o, $(LIB_SRC))

# Les tests : tous les .c de test/ (un seul d'entre eux contient main)
TEST_SRC = $(wildcard tests/*.c)
TEST_OBJ = $(patsubst tests/%.c, $(BUILD)/test/%.o, $(TEST_SRC))

BENCH_ITERS = 30

# Cibles qui ne sont pas des fichiers
.PHONY: all test bench plot clean

all: $(BUILD)/main $(BUILD)/tests

# Édition de liens. $@ = la cible, $^ = toutes ses dépendances
$(BUILD)/main: $(BUILD)/main.o $(LIB_OBJ)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)

$(BUILD)/tests: $(TEST_OBJ) $(LIB_OBJ)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)

# Compilation d'un .c en .o. $< = le .c, $(@D) = le dossier de la cible
$(BUILD)/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD)/test/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

test: $(BUILD)/tests
	./$(BUILD)/tests

bench: $(BUILD)/main
	./$(BUILD)/main $(BENCH_ITERS) > docs/results.csv

plot:
	python3 script/plot_results.py

clean:
	rm -rf $(BUILD)

# Dépendances vers les .h produites par -MMD (ignorées si elles n'existent pas encore)
-include $(LIB_OBJ:.o=.d) $(TEST_OBJ:.o=.d) $(BUILD)/main.d
