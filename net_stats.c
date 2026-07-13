#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include "net_stats.skel.h"
#define TASK_COMM_LEN 16
struct transmit { __u32 saddr; __u32 daddr; __u16 lport; __u16 dport; __u32 pid; char comm[TASK_COMM_LEN]; __u32 lost; __u32 count; __u32 recount; };
static volatile sig_atomic_t exiting = 0;
static void sig_handler(int sig) { exiting = 1; }
static void print_map(int fd) {    
__u64 prev_key = 0, key = 0;    
struct transmit e;    
char s[16], d[16];    
int has = 0;    
printf("\n========== eBPF TCP Monitor ==========\n\n");    
printf("%-7s %-14s %-18s %-18s %-6s %-6s %-7s %-7s %-6s %s\n","PID","COMM","SADDR","DADDR","LPORT","DPORT","COUNT","RETRAN","LOST","LOSS%");    
printf("%-7s %-14s %-18s %-18s %-6s %-6s %-7s %-7s %-6s %s\n","---","----","-----","-----","-----","-----","-----","------","----","------");    
while (bpf_map_get_next_key(fd, &prev_key, &key) == 0) {        
memset(&e, 0, sizeof(e));        
if (bpf_map_lookup_elem(fd, &key, &e) == 0) {            
inet_ntop(AF_INET, &e.saddr, s, sizeof(s));            
inet_ntop(AF_INET, &e.daddr, d, sizeof(d));            
unsigned int orig = e.count - e.recount;            
float loss = orig > 0 ? (float)e.lost / orig * 100.0 : 0.0;            
printf("%-7u %-14s %-18s %-18s %-6u %-6u %-7u %-7u %-6u %.2f%%\n",e.pid,e.comm,s,d,e.lport,ntohs(e.dport),e.count,e.recount,e.lost,loss);            
has = 1;        
}        
prev_key = key;    
}    
if (!has) printf("  (waiting for traffic... try: curl http://baidu.com)\n");    
printf("\n");
}
int main(int argc, char **argv) {    
struct net_stats_bpf *skel; int fd, err;    
signal(SIGINT, sig_handler); signal(SIGTERM, sig_handler);    
skel = net_stats_bpf__open_and_load();    
if (!skel) { fprintf(stderr, "Failed to load BPF\n"); return 1; }    
err = net_stats_bpf__attach(skel);    
if (err) { fprintf(stderr, "Attach failed: %d\n", err); goto cleanup; }    
fd = bpf_map__fd(skel->maps.transmit_map);    
printf("Monitor started. Ctrl-C to stop.\n");    
while (!exiting) { print_map(fd); sleep(2); }    
printf("\nDone.\n");
cleanup:    
net_stats_bpf__destroy(skel);    
return 0;
}
