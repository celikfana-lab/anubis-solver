# The v5e 64-byte instruction-word assembler.
NAME := CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld

all: $(NAME)

$(NAME): pfasm.c pfasm.h
	$(CC) -O2 -Wall -Wextra -o $@ pfasm.c

test: $(NAME)
	./$(NAME) --selftest

clean:
	rm -f $(NAME)
