#include <stdio.h>
#include <string.h>

/* Small ELF fixture: stack protector + fortify make the hardening checks light up. */
int main(int argc, char **argv) {
    char buf[64];
    strncpy(buf, argc > 1 ? argv[1] : "world", sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    printf("hello, %s! see https://ratatui.rs\n", buf);
    return 0;
}
