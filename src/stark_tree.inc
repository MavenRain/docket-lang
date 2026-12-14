/* PDF pages 5, 6 and 8. Inline the bit equations in air_round_block.
   Work in place. Slots use little-endian Keccak lanes. */
typedef V Bits[64];
typedef struct { V d[6], live; } Branch;
typedef struct { V used, head, count, rank[128][8], cell[256][5]; } Image;

static void rounds(Bits a[25]) {
  static const B rot[]={1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
  static const B dst[]={10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
  unsigned lfsr=1;
  for (unsigned round=0;round<24 && !p.error;round++) {
    Bits c[5];
    for (unsigned j=0;j<5;j++) for (unsigned b=0;b<64;b++) {
      V v=a[j][b];
      for (unsigned i=j+5;i<25;i+=5) v=parity(v,a[i][b]);
      c[j][b]=v;
    }
    for (unsigned j=0;j<5;j++) for (unsigned b=0;b<64;b++) {
      V d=parity(c[(j+4)%5][b],c[(j+1)%5][(b+63)&63]);
      for (unsigned i=j;i<25;i+=5) a[i][b]=parity(a[i][b],d);
    }
    Bits first;
    memcpy(first,a[1],sizeof first);
    for (unsigned b=0;b<64;b++) {
      V v=first[b];
      unsigned z=b;
      for (unsigned i=0;i<24;i++) {
        z=(z+rot[i])&63;
        V t=a[dst[i]][z];
        a[dst[i]][z]=v;
        v=t;
      }
    }
    for (unsigned j=0;j<25;j+=5) for (unsigned b=0;b<64;b++) {
      V r[5];
      for (unsigned i=0;i<5;i++) r[i]=a[j+i][b];
      for (unsigned i=0;i<5;i++) {
        V t=both(inv(r[(i+1)%5]),r[(i+2)%5]);
        a[j+i][b]=parity(r[i],t);
      }
    }
    for (unsigned i=0;i<7;i++) {
      unsigned z=(1u<<i)-1;
      if (lfsr&1) a[0][z]=inv(a[0][z]);
      lfsr=((lfsr<<1)^((lfsr&128)?0x71:0))&255;
    }
  }
}
static Lane little(const B *b) {
  Lane v=0;
  for (unsigned i=0;i<8;i++) v|=(Lane)b[i]<<(8*i);
  return v;
}
typedef struct { B b[208]; V v[12]; B pos[12], swap[12]; unsigned n; } Message;
static void insert(Message *m, unsigned at, V x, unsigned big) {
  m->pos[m->n]=(B)at;
  m->swap[m->n]=(B)big;
  m->v[m->n++]=x;
}
static void sponge(Message *m, unsigned size, V *out) {
  Bits a[25];
  unsigned total=size<104?104:208;
  m->b[size]=1;
  m->b[total-1]|=128;
  for (unsigned i=0;i<25;i++) for (unsigned j=0;j<64;j++) a[i][j]=k(0);
  for (unsigned off=0;off<total;off+=104) {
    for (unsigned i=0;i<104;i++) for (unsigned j=0;j<8;j++) if ((m->b[off+i]>>j)&1) {
      V *v=&a[i>>3][8*(i&7)+j];
      *v=inv(*v);
    }
    for (unsigned j=0;j<m->n;j++) {
      unsigned at=m->pos[j];
      if (at+8<=off || at>=off+104) continue;
      Bits b;
      unpack(m->v[j],b,64);
      for (unsigned i=0;i<64;i++) {
        unsigned index=at+(m->swap[j]?7-i/8:i/8);
        if (index>=off && index<off+104) {
          index-=off;
          V *v=&a[index>>3][8*(index&7)+(i&7)];
          *v=parity(*v,b[i]);
        }
      }
    }
    rounds(a);
  }
  for (unsigned j=0;j<6;j++) out[j]=pack(a[j]);
}
static void empty_hashes(Hash *empty) {
  keccak384((const B *)"DE",2,empty[0].b);
  for (unsigned level=1;level<10;level++) {
    B b[101]={'D','N',(B)level,255,255};
    memcpy(b+5,empty[level-1].b,48);
    memcpy(b+53,empty[level-1].b,48);
    keccak384(b,sizeof b,empty[level].b);
  }
}
static void hash_node(Branch *node, Message *m, unsigned size, Hash empty) {
  V d[6];
  if (!node->live.fixed || node->live.v) sponge(m,size,d);
  else for (unsigned i=0;i<6;i++) d[i]=k(0);
  for (unsigned i=0;i<6;i++) node->d[i]=choose(node->live,d[i],k(little(empty.b+8*i)));
}
static void root_of(const Image *im, const V *present, const B *expected) {
  Hash empty[10];
  Branch stack[10];
  empty_hashes(empty);
  for (unsigned i=0;i<512 && !p.error;i++) {
    Branch right;
    unsigned cell=i>=256, id=i&255;
    right.live=i<128?present[i]:cell?im->cell[id][0]:k(0);
    Message m={.b={'D','L',(B)cell,(B)id,1}};
    if (i<128 || cell) {
      const V *v=cell?im->cell[id]+1:im->rank[i];
      for (unsigned j=0;j<(cell?4u:8u);j++) insert(&m,5+8*j,v[j^3],1);
    }
    hash_node(&right,&m,cell?37:69,empty[0]);
    unsigned level=0;
    for (unsigned pos=i;pos&1;pos>>=1) {
      Branch *left=&stack[level++];
      Message pair={.b={'D','N',(B)level,0,(B)(pos>>1)}};
      for (unsigned j=0;j<6;j++) {
        insert(&pair,5+8*j,left->d[j],0);
        insert(&pair,53+8*j,right.d[j],0);
      }
      right.live=either(left->live,right.live);
      hash_node(&right,&pair,101,empty[level]);
    }
    stack[level]=right;
  }
  if (p.error) return;
  Message root={.b={'D','S',1}};
  memcpy(root.b+3,p.instance,36);
  insert(&root,63,im->used,1);
  insert(&root,95,im->head,1);
  insert(&root,127,im->count,1);
  for (unsigned j=0;j<6;j++) insert(&root,135+8*j,stack[9].d[j],0);
  V top[6];
  sponge(&root,183,top);
  for (unsigned j=0;j<6;j++) equal(top[j],k(little(expected+8*j)));
}
