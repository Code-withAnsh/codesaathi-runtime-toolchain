#!/bin/sh
# Fixed benign compiler smoke ONLY, not provider isolation proof. Container
# itself must be launched no network/credentials, readonly root/tmpfs, nonroot.
set -eu
cd /tmp
test "$(printf '2 3\n' | python3 -c 'a,b=map(int,input().split());print(a+b)')" = 5
test "$(printf '2 3\n' | node -e 'const fs=require("node:fs");console.log(fs.readFileSync(0,"utf8").trim().split(/\s+/).map(Number).reduce((a,b)=>a+b,0))')" = 5
printf 'let a:number=2;let b:number=3; console.log(a+b);\n' > t.ts
tsgo --strict --target ES2022 --outDir /tmp /tmp/t.ts
test "$(node /tmp/t.js)" = 5
cat > Main.java <<'JAVA'
public class Main {public static void main(String[] a){java.util.Scanner s=new java.util.Scanner(System.in);System.out.println(s.nextInt()+s.nextInt());}}
JAVA
javac Main.java
test "$(printf '2 3\n' | java -Xmx128m Main)" = 5
cat > c.c <<'C'
#include <stdio.h>
int main(void){int a,b;if(scanf("%d %d",&a,&b)!=2)return 1;printf("%d\n",a+b);return 0;}
C
gcc -O2 c.c -o c
test "$(printf '2 3\n' | ./c)" = 5
cat > cpp.cpp <<'CPP'
#include <iostream>
int main(){int a,b; if(!(std::cin>>a>>b)) return 1;std::cout<<a+b<<"\n";}
CPP
g++ -O2 cpp.cpp -o cpp
test "$(printf '2 3\n' | ./cpp)" = 5
printf 'SIX_FIXED_COMPILER_SMOKE_PASS\n'
