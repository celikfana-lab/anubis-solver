CFLAGS += -O2
LDFLAGS += -lm

malbolge20: malbolge20.o 
	$(CC) -o malbolge20 malbolge20.c $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $<
clean:
	rm -f malbolge20.o

