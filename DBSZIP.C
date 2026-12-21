/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSZIP.C - unpacking zipped mail bundles (stored and deflated members) *
 *                                                                          *
 *   Original development: Matt McIntosh, DachshBoard Software              *
 *   Converted by Elwynor Technologies                                      *
 *                                                                          *
 * Copyright (C) 2026 Elwynor Technologies.  All Rights Reserved.           *
 *                                                                          *
 * This program is free software: you can redistribute it and/or modify     *
 * it under the terms of the GNU Affero General Public License as published *
 * by the Free Software Foundation, either version 3 of the License, or     *
 * (at your option) any later version.                                      *
 *                                                                          *
 * This program is distributed in the hope that it will be useful,          *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of           *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the             *
 * GNU Affero General Public License for more details.                      *
 *                                                                          *
 * You should have received a copy of the GNU Affero General Public License *
 * along with this program. If not, see <https://www.gnu.org/licenses/>.    *
 *                                                                          *
 ****************************************************************************/

/*
   Only members with a plain 8.3 name ending .PKT are accepted.  A member
   is written under a temporary name and renamed once its CRC is right.
   Nothing already there is overwritten.
*/

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include "DBSZIP.H"
#include "DBSCRT.H"

static UINT
get16(const UCHAR *p)
{
    return(p[0] | ((UINT)p[1] << 8));
}

static ULONG
get32(const UCHAR *p)
{
    return(get16(p) | ((ULONG)get16(p+2) << 16));
}

static ULONG
crc32add(ULONG crc, const UCHAR *p, UINT n)
{
    static ULONG table[256];
    ULONG c;
    UINT i, k;

    if (table[1] == 0) {
        for (i=0 ; i < 256 ; i++) {
            for (c=i, k=0 ; k < 8 ; k++) {
                c=(c&1) ? 0xEDB88320UL^(c >> 1) : c >> 1;
            }
            table[i]=c;
        }
    }
    while (n--) {
        crc=table[(UINT)(crc^*p++)&0xFF]^(crc >> 8);
    }
    return(crc);
}

/*
 * dbsZipCrc16 - the CRC ARC and LHA use (polynomial A001, reflected, start 0)
 */
UINT
dbsZipCrc16(UINT crc, const UCHAR *p, UINT n)
{
    static UINT table[256];
    UINT c, i, k;

    if (table[1] == 0) {
        for (i=0 ; i < 256 ; i++) {
            for (c=i, k=0 ; k < 8 ; k++) {
                c=(c&1) ? 0xA001U^(c >> 1) : c >> 1;
            }
            table[i]=c;
        }
    }
    while (n--) {
        crc=table[(crc^*p++)&0xFF]^(crc >> 8);
    }
    return(crc);
}

ULONG
dbsZipCrc32(ULONG crc, const UCHAR *p, UINT n)
{
    return(crc32add(crc,p,n));
}

static INT
inbyte(struct dbszip *z)
{
    if (z->inleft == 0) {
        z->err=1;
        return(0);
    }
    if (z->inpos >= z->inlen) {
        z->inlen=(UINT)fread(z->inbuf,1,DBS_ZINBUF,z->fp);
        z->inpos=0;
        if (z->inlen == 0) {
            z->err=1;
            return(0);
        }
    }
    if (z->inleft > 0) {
        z->inleft--;
    }
    return(z->inbuf[z->inpos++]);
}

/*
 * nextbyte - next input byte, or -1 at the end of the file (not an error)
 */
static INT
nextbyte(struct dbszip *z)
{
    if (z->inleft == 0) {
        return(-1);
    }
    if (z->inpos >= z->inlen) {
        z->inlen=(UINT)fread(z->inbuf,1,DBS_ZINBUF,z->fp);
        z->inpos=0;
        if (z->inlen == 0) {
            return(-1);
        }
    }
    if (z->inleft > 0) {
        z->inleft--;
    }
    return(z->inbuf[z->inpos++]);
}

static UINT
bits(struct dbszip *z,INT need)         /* next 'need' bits, low first     */
{
    ULONG v=z->bitbuf;

    while (z->bitcnt < need) {
        v|=(ULONG)inbyte(z) << z->bitcnt;
        z->bitcnt+=8;
    }
    z->bitbuf=v >> need;
    z->bitcnt-=need;
    return((UINT)(v&((1UL << need)-1)));
}

static VOID
flush(struct dbszip *z)
{
    if (z->wpos == 0) {
        return;
    }
    if (z->crc16) {
        z->crc=dbsZipCrc16((UINT)z->crc,z->obuf,z->wpos);
    }
    else {
        z->crc=crc32add(z->crc,z->obuf,z->wpos);
    }
    z->total+=z->wpos;
    if (z->total > DBS_ZMAXOUT
     || fwrite(z->obuf,1,z->wpos,z->out) != z->wpos) {
        z->err=1;
    }
    z->wpos=0;
}

static VOID
put(struct dbszip *z, INT c)
{
    z->obuf[z->wpos++]=(UCHAR)c;
    if (z->wpos == z->osize) {
        flush(z);
    }
}

/*
 * outbyte - one decoded byte; with rle set, 0x90 n repeats the byte before
 */
static VOID
outbyte(struct dbszip *z, INT c)
{
    INT n;

    if (!z->rle) {
        put(z,c);
    }
    else if (z->rlestate) {
        z->rlestate=0;
        if (c == 0) {
            put(z,0x90);
            z->rlelast=0x90;
        }
        else {
            for (n=c-1 ; n > 0 && !z->err ; n--) {
                put(z,z->rlelast);
            }
        }
    }
    else if (c == 0x90) {
        z->rlestate=1;
    }
    else {
        put(z,c);
        z->rlelast=c;
    }
}

/*
 * build - 0 if the lengths are usable
 */
static INT
build(struct dbshuff *h, const SHORT *length, INT n)
{
    SHORT offs[16];
    INT sym, len, left;

    for (len=0 ; len < 16 ; len++) {
        h->count[len]=0;
    }
    for (sym=0 ; sym < n ; sym++) {
        h->count[length[sym]]++;
    }
    for (left=1, len=1 ; len < 16 ; len++) {
        left<<=1;
        left-=h->count[len];
        if (left < 0) {
            return(-1);                 /* over-subscribed                 */
        }
    }
    for (offs[1]=0, len=1 ; len < 15 ; len++) {
        offs[len+1]=offs[len]+h->count[len];
    }
    for (sym=0 ; sym < n ; sym++) {
        if (length[sym] != 0) {
            h->symbol[offs[length[sym]]++]=(SHORT)sym;
        }
    }
    return(0);
}

static INT
decode(struct dbszip *z, const struct dbshuff *h)
{
    INT len, code=0, first=0, index=0, count;

    for (len=1 ; len < 16 ; len++) {
        code|=bits(z,1);
        count=h->count[len];
        if (code-count < first) {
            return(h->symbol[index+(code-first)]);
        }
        index+=count;
        first+=count;
        first<<=1;
        code<<=1;
    }
    z->err=1;
    return(256);
}

static VOID
codes(struct dbszip *z)                 /* the symbols of one block        */
{
    static const UINT lbase[29]={3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258};
    static const SHORT lext[29]={0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,
        4,5,5,5,5,0};
    static const UINT dbase[30]={1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,
        193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,
        24577};
    static const SHORT dext[30]={0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,
        10,10,11,11,12,12,13,13};
    INT sym;
    UINT len, dist;

    while (!z->err) {
        sym=decode(z,&z->lit);
        if (sym == 256) {
            return;
        }
        if (sym < 256) {
            outbyte(z,sym);
            continue;
        }
        sym-=257;
        if (sym >= 29) {
            break;
        }
        len=lbase[sym]+bits(z,lext[sym]);
        sym=decode(z,&z->dist);
        if (sym >= 30) {
            break;
        }
        dist=dbase[sym]+bits(z,dext[sym]);
        if (z->total == 0 && dist > z->wpos) {
            break;                      /* points before the start         */
        }
        while (len-- > 0 && !z->err) {
            outbyte(z,z->window[(z->wpos-dist)&(DBS_ZWINDOW-1)]);
        }
    }
    z->err=1;
}

static VOID
dynamic(struct dbszip *z)               /* read the block's code tables    */
{
    static const SHORT order[19]={16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,
        15};
    static SHORT length[288+32];
    INT nlen, ndist, ncode, i, sym, len, rep;

    nlen=bits(z,5)+257;
    ndist=bits(z,5)+1;
    ncode=bits(z,4)+4;
    if (nlen > 286 || ndist > 30) {
        z->err=1;
        return;
    }
    for (i=0 ; i < 19 ; i++) {
        length[order[i]]=(SHORT)(i < ncode ? bits(z,3) : 0);
    }
    if (build(&z->lit,length,19) != 0) {
        z->err=1;
        return;
    }
    for (i=0 ; i < nlen+ndist && !z->err ; ) {
        sym=decode(z,&z->lit);
        if (sym < 16) {
            length[i++]=(SHORT)sym;
            continue;
        }
        len=0;
        if (sym == 16) {
            if (i == 0) {
                break;
            }
            len=length[i-1];
            rep=3+bits(z,2);
        }
        else {
            rep=sym == 17 ? 3+bits(z,3) : 11+bits(z,7);
        }
        if (i+rep > nlen+ndist) {
            break;
        }
        while (rep--) {
            length[i++]=(SHORT)len;
        }
    }
    if (i != nlen+ndist || build(&z->lit,length,nlen) != 0
     || build(&z->dist,length+nlen,ndist) != 0) {
        z->err=1;
        return;
    }
    codes(z);
}

static VOID
fixed(struct dbszip *z)
{
    static SHORT length[288];
    INT i;

    for (i=0 ; i < 288 ; i++) {
        length[i]=(SHORT)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
    }
    build(&z->lit,length,288);
    for (i=0 ; i < 30 ; i++) {
        length[i]=5;
    }
    build(&z->dist,length,30);
    codes(z);
}

static VOID
inflate_(struct dbszip *z)
{
    INT last, type;
    UINT len;

    z->bitbuf=0;
    z->bitcnt=0;
    do {
        last=bits(z,1);
        type=bits(z,2);
        if (type == 0) {
            z->bitbuf=0;
            z->bitcnt=0;
            len=bits(z,8);
            len|=bits(z,8) << 8;
            bits(z,8);
            bits(z,8);
            while (len-- > 0 && !z->err) {
                outbyte(z,inbyte(z));
            }
        }
        else if (type == 1) {
            fixed(z);
        }
        else if (type == 2) {
            dynamic(z);
        }
        else {
            z->err=1;
        }
    } while (!last && !z->err);
}


/*
 * istar - does this block look like a tar header?
 */
static INT
istar(const UCHAR *h)
{
    ULONG sum=0, want=0;
    INT i;

    if (h[0] == '\0') {
        return(0);
    }
    for (i=0 ; i < 512 ; i++) {
        sum+=(i >= 148 && i < 156) ? ' ' : h[i];
    }
    for (i=148 ; i < 156 && h[i] == ' ' ; i++) {
    }
    for ( ; i < 156 && h[i] >= '0' && h[i] <= '7' ; i++) {
        want=want*8+(h[i]-'0');
    }
    return(want == sum && (h[155] == ' ' || h[155] == '\0'));
}

static VOID
basename_(struct dbszip *z, const CHAR *path)
{
    static const CHAR days[]="SUMOTUWETHFRSA";
    const CHAR *p, *q;
    INT n;

    for (p=q=path ; *q != '\0' ; q++) {
        if (*q == '/' || *q == '\\' || *q == ':') {
            p=q+1;
        }
    }
    n=(INT)strlen(p);
    if (n >= 3 && (strcmp(p+n-3,".gz") == 0 || strcmp(p+n-3,".GZ") == 0)) {
        n-=3;
    }
    else if (n >= 2 && (strcmp(p+n-2,".Z") == 0 || strcmp(p+n-2,".z") == 0)) {
        n-=2;
    }
    if (n >= (INT)sizeof(z->base)) {
        n=0;
    }
    memcpy(z->base,p,n);
    z->base[n]='\0';
    /* a mail bundle (.MO0 and so on) holds the packet <name>.PKT */
    if (n >= 5 && z->base[n-4] == '.' && isdigit((UCHAR)z->base[n-1])) {
        for (p=days ; *p != '\0' ; p+=2) {
            if (toupper((UCHAR)z->base[n-3]) == p[0]
             && toupper((UCHAR)z->base[n-2]) == p[1]) {
                DBSSTRCPY(z->base+n-3,4,"PKT");
                break;
            }
        }
    }
}

/*
 * gzopen - the header of a gzip file; 0 if it is not one we can read
 */
static INT
gzopen(struct dbszip *z, const UCHAR *h)
{
    INT flg=h[3], c;
    UINT n;

    if (h[2] != 8 || (flg&0xE0) != 0) {
        return(0);
    }
    fseek(z->fp,10L,SEEK_SET);
    if (flg&4) {
        n=(UINT)(fgetc(z->fp)&0xFF);
        n|=(UINT)(fgetc(z->fp)&0xFF) << 8;
        if (fseek(z->fp,(LONG)n,SEEK_CUR) != 0) {
            return(0);
        }
    }
    if (flg&8) {                        /* the name it was packed under    */
        n=0;
        while ((c=fgetc(z->fp)) > 0) {
            if (n < sizeof(z->base)-1) {
                z->base[n++]=(CHAR)c;
            }
        }
        if (c < 0 || n >= sizeof(z->base)-1) {
            n=0;
        }
        z->base[n]='\0';
    }
    if (flg&16) {
        while ((c=fgetc(z->fp)) > 0) {
        }
        if (c < 0) {
            return(0);
        }
    }
    if (flg&2) {
        fgetc(z->fp);
        fgetc(z->fp);
    }
    return(!feof(z->fp));
}

/*
 * dbsZipOpen - 0 = not an archive we can read
 */
INT
dbsZipOpen(struct dbszip *z, const CHAR *path)
{
    UCHAR *p;
    LONG size, back;
    UINT n, i;

    z->out=NULL;
    z->ext=NULL;
    z->stem=NULL;
    z->tmp[0]='\0';
    z->base[0]='\0';
    z->kind=DBS_KZIP;
    z->inleft=-1;
    z->crc16=0;
    z->rle=0;
    z->obuf=z->window;
    z->osize=DBS_ZWINDOW;
    if ((z->fp=fopen(path,"rb")) == NULL) {
        return(0);
    }
    if (dbsDwcCheck(z->fp)) {           /* no signature at the start       */
        z->kind=DBS_KDWC;
        z->left=1;
        z->dirpos=0;
        return(1);
    }
    fseek(z->fp,0L,SEEK_SET);
    n=(UINT)fread(z->window,1,512,z->fp);
    if (n >= 34 && memcmp(z->window,"ZOO ",4) == 0
     && get32(z->window+20) == 0xFDC4A7DCUL && get32(z->window+24) >= 34UL) {
        z->kind=DBS_KZOO;
        z->left=1;
        z->dirpos=(LONG)get32(z->window+24);
        return(1);
    }
    if (n >= 13 && z->window[0] == 'L' && z->window[1] == 'M'
     && z->window[2] == 0x1A && z->window[3] == 8
     && z->window[8] == 0x80 && z->window[9] == 0xD1 && z->window[10] == 5
     && z->window[11] == 0 && z->window[12] == 0) {
        z->kind=DBS_KLIM;
        z->left=1;
        z->dirpos=13;
        return(1);
    }
#ifndef __MSDOS__
    if (n >= 8 && memcmp(z->window,"Rar!\x1A\x07",6) == 0
     && ((z->window[6] == 0 && n >= 7) || (z->window[6] == 1
      && z->window[7] == 0))) {
        z->kind=DBS_KRAR;
        z->left=1;
        z->dirpos=0;
        return(1);
    }
#endif
    if (n >= 32 && memcmp(z->window,"7z\xBC\xAF\x27\x1C",6) == 0
     && z->window[6] == 0) {
        z->kind=DBS_K7Z;
        z->left=1;
        z->dirpos=0;
        return(1);
    }
    if (n >= 22 && z->window[0] == 0x1A && z->window[3] == 0x25
     && ((z->window[1] == 'H' && z->window[2] == 'P')
      || (z->window[1] == 'S' && z->window[2] == 'T'))) {
        z->kind=DBS_KHYP;
        z->left=1;
        z->dirpos=0;
        return(1);
    }
    if (n >= 12 && memcmp(z->window,"HLSQZ",5) == 0) {
        z->kind=DBS_KSQZ;
        z->left=1;
        z->dirpos=8;
        return(1);
    }
    if (n >= 40 && z->window[0] == 0x60 && z->window[1] == 0xEA) {
        z->kind=DBS_KARJ;
        z->left=1;
        z->dirpos=0;
        return(1);
    }
    if (n >= 30 && z->window[2] == '-' && z->window[3] == 'l'
     && (z->window[4] == 'h' || z->window[4] == 'z') && z->window[6] == '-'
     && z->window[20] <= 2) {
        z->kind=DBS_KLHA;
        z->left=1;
        z->dirpos=0;
        return(1);
    }
    if (n >= 29 && z->window[0] == 0x1A && z->window[1] >= 1
     && z->window[1] <= 11) {
        z->kind=DBS_KARC;
        z->left=1;
        z->dirpos=0;
        return(1);
    }
    if (n >= 10 && z->window[0] == 0x1F && z->window[1] == 0x8B) {
        basename_(z,path);
        z->kind=DBS_KGZ;
        z->left=1;
        if (gzopen(z,z->window)) {
            return(1);
        }
        dbsZipClose(z);
        return(0);
    }
    if (n >= 3 && z->window[0] == 0x1F && z->window[1] == 0x9D) {
        z->maxbits=z->window[2]&0x1F;
        z->block=(z->window[2]&0x80) != 0;
        if (z->maxbits >= 9 && z->maxbits <= DBS_ZBITS
         && (z->window[2]&0x60) == 0) {
            basename_(z,path);
            z->kind=DBS_KZ;
            z->left=1;
            fseek(z->fp,3L,SEEK_SET);
            return(1);
        }
        dbsZipClose(z);
        return(0);
    }
    if (n == 512 && istar(z->window)) {
        z->kind=DBS_KTAR;
        z->left=1;
        fseek(z->fp,0L,SEEK_SET);
        return(1);
    }
    if (fseek(z->fp,0L,SEEK_END) == 0 && (size=ftell(z->fp)) >= 22) {
        back=size < 4096L ? size : 4096L; /* end record, comment  */
        fseek(z->fp,size-back,SEEK_SET);
        n=(UINT)fread(z->window,1,(UINT)back,z->fp);
        for (i=n >= 22 ? n-22+1 : 0 ; i-- > 0 ; ) {
            p=z->window+i;
            if (get32(p) == 0x06054B50UL) {
                z->left=get16(p+10);
                z->dirpos=(LONG)get32(p+16);
                if (z->dirpos >= 0 && z->dirpos < size) {
                    return(1);
                }
                break;
            }
        }
    }
    dbsZipClose(z);
    return(0);
}

static INT
packetname(const CHAR *s, INT n)        /* a plain 8.3 name ending .PKT?   */
{
    INT i;

    if (n < 5 || n > 12 || s[n-4] != '.' || toupper((UCHAR)s[n-3]) != 'P'
     || toupper((UCHAR)s[n-2]) != 'K'
     || toupper((UCHAR)s[n-1]) != 'T') {
        return(0);
    }
    for (i=0 ; i < n-4 ; i++) {
        if (!isalnum((UCHAR)s[i]) && strchr("_-$~!#%&@^",s[i]) == NULL) {
            return(0);
        }
        if (s[i] == '\0') {
            return(0);
        }
    }
    return(1);
}

static INT
numbered(const CHAR *s,INT n,const CHAR *stem) /* "<stem>.nnn"?          */
{
    INT i;

    for (i=0 ; stem[i] != '\0' ; i++) {
        if (i >= n || toupper((UCHAR)s[i])
                 != toupper((UCHAR)stem[i])) {
            return(0);
        }
    }
    return(n == i+4 && s[i] == '.' && isdigit((UCHAR)s[i+1])
       && isdigit((UCHAR)s[i+2]) && isdigit((UCHAR)s[i+3]));
}

static INT
exists(const CHAR *path)
{
    FILE *fp;

    if ((fp=fopen(path,"rb")) == NULL) {
        return(0);
    }
    fclose(fp);
    return(1);
}

/*
 * namefits - may this member be unpacked under this name?
 */
static INT
namefits(const struct dbszip *z, const CHAR *name, INT n)
{
    return(z->stem == NULL ? packetname(name,n) : numbered(name,n,z->stem));
}

INT
dbsZipFits(const struct dbszip *z, const CHAR *name, INT n)
{
    return(namefits(z,name,n));
}

INT
dbsZipByte(struct dbszip *z)
{
    return(nextbyte(z));
}

VOID
dbsZipPut(struct dbszip *z, INT c)
{
    outbyte(z,c);
}

/*
 * dbsZipBegin - open the temporary file and start a fresh member
 */
INT
dbsZipBegin(struct dbszip *z, const CHAR *dir)
{
    sprintf(z->tmp,"%sDBSUNZIP.TMP",dir);
    if ((z->out=fopen(z->tmp,"wb")) == NULL) {
        z->tmp[0]='\0';
        return(0);
    }
    z->total=0;
    z->crc=z->crc16 ? 0 : 0xFFFFFFFFUL;
    z->wpos=0;
    z->obuf=z->window;
    z->osize=DBS_ZWINDOW;
    z->rlestate=0;
    z->rlelast=0;
    z->inpos=z->inlen=0;
    z->err=0;
    return(1);
}

/*
 * dbsZipEnd - 1 if everything was written and nothing went wrong
 */
INT
dbsZipEnd(struct dbszip *z)
{
    flush(z);
    if (fclose(z->out) != 0) {
        z->err=1;
    }
    z->out=NULL;
    return(!z->err);
}

/*
 * deliver - give the finished temporary file its name; never overwrites
 */
INT
dbsZipDeliver(const CHAR *dir, const CHAR *tmp, const CHAR *name)
{
    CHAR path[160];
    UINT n, i;
    INT tries;

    sprintf(path,"%s%s",dir,name);
    n=(UINT)strlen(name)-4;
    for (tries=0 ; exists(path) && tries < 100 ; tries++) {
        i=n > 6 ? 6 : n;
        sprintf(path,"%s%.*s%02d.PKT",dir,(INT)i,name,tries);
    }
    if (exists(path) || rename(tmp,path) != 0) {
        remove(tmp);
        return(-1);
    }
    return(1);
}

/*
 * lzcode - the next n-bit code, or -1 at the end of the data
 */
static LONG
lzcode(struct dbszip *z, INT n)
{
    LONG v;
    INT c;

    while (z->bitcnt < n) {
        if ((c=nextbyte(z)) < 0) {
            return(-1);
        }
        z->bitbuf|=(ULONG)c << z->bitcnt;
        z->bitcnt+=8;
    }
    v=(LONG)(z->bitbuf&((1UL << n)-1));
    z->bitbuf>>=n;
    z->bitcnt-=n;
    return(v);
}

/*
 * dbsZipLzw - Unix compress style LZW (used by .Z and ARC): codes of 9 up to
 *             maxbits bits, low bit first; code 256 clears the table when block
 *             is set; codes of a group of eight are padded out whenever the
 *             width changes or the table is cleared.  1 if the data ran out
 *             cleanly.
 */
INT
dbsZipLzw(struct dbszip *z,        /* decoder state                         */
          INT maxbits,             /* widest code, at most DBS_ZBITS        */
          INT block)               /* 1: code 256 clears the table          */
{
    UINT nfree, maxmax, maxcode, code, incode, old=0, fin=0, sp, grp=0;
    INT nbits=9, first=1;
    LONG v;
    UCHAR *suffix, *stack;

#ifdef __MSDOS__
    suffix=z->window;                   /* the window is not needed here   */
    stack=z->window+(1U << DBS_ZBITS);
    z->obuf=z->window+2*(1U << DBS_ZBITS);
    z->osize=DBS_ZWINDOW-2*(1U << DBS_ZBITS);
#else
    suffix=z->lzsuffix;
    stack=z->lzstack;
#endif
    maxmax=1U << maxbits;
    nfree=block ? 257 : 256;
    maxcode=(1U << nbits)-1;
    z->bitbuf=0;
    z->bitcnt=0;
    for ( ; ; ) {
        if (nfree > maxcode && nbits < maxbits) {
            for ( ; (grp&7) != 0 ; grp++) {   /* finish the group of eight */
                if (lzcode(z,nbits) < 0) {
                    return(!z->err);
                }
            }
            nbits++;
            maxcode=(1U << nbits)-1;
            grp=0;
        }
        if ((v=lzcode(z,nbits)) < 0) {
            return(!z->err);
        }
        grp++;
        code=(UINT)v;
        if (block && code == 256) {
            for ( ; (grp&7) != 0 ; grp++) {
                if (lzcode(z,nbits) < 0) {
                    return(!z->err);
                }
            }
            nbits=9;
            maxcode=(1U << nbits)-1;
            nfree=257;
            grp=0;
            first=1;
            continue;
        }
        if (first) {
            if (code > 255) {
                z->err=1;
                return(0);
            }
            fin=old=code;
            outbyte(z,(INT)code);
            first=0;
            continue;
        }
        incode=code;
        sp=0;
        if (code >= nfree) {
            if (code > nfree) {
                z->err=1;
                return(0);
            }
            stack[sp++]=(UCHAR)fin;
            code=old;
        }
        while (code >= 256) {
            if (sp >= maxmax-2) {
                z->err=1;
                return(0);
            }
            stack[sp++]=suffix[code];
            code=z->lzprefix[code];
        }
        fin=code;
        stack[sp++]=(UCHAR)code;
        while (sp > 0) {
            outbyte(z,stack[--sp]);
        }
        if (nfree < maxmax) {
            z->lzprefix[nfree]=(USHORT)old;
            suffix[nfree]=(UCHAR)fin;
            nfree++;
        }
        old=incode;
        if (z->err) {
            return(0);
        }
    }
}

/*
 * unpackone - gzip or compress data into the temporary file; 1 if good
 */
static INT
unpackone(struct dbszip *z, const CHAR *dir)
{
    ULONG crc, isize;
    INT i, c;

    if (!dbsZipBegin(z,dir)) {
        return(0);
    }
    if (z->kind == DBS_KGZ) {
        inflate_(z);
    }
    else {
        dbsZipLzw(z,z->maxbits,z->block);
    }
    dbsZipEnd(z);
    if (!z->err && z->kind == DBS_KGZ) {
        crc=isize=0;
        for (i=0 ; i < 4 ; i++) {
            if ((c=nextbyte(z)) < 0) {
                z->err=1;
            }
            crc|=(ULONG)(c&0xFF) << (8*i);
        }
        for (i=0 ; i < 4 ; i++) {
            if ((c=nextbyte(z)) < 0) {
                z->err=1;
            }
            isize|=(ULONG)(c&0xFF) << (8*i);
        }
        if ((z->crc^0xFFFFFFFFUL) != crc || (ULONG)z->total != isize) {
            z->err=1;
        }
    }
    if (z->err) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(0);
    }
    return(1);
}

static ULONG
octnum(const UCHAR *p, INT n)
{
    ULONG v=0;
    INT i;

    for (i=0 ; i < n && p[i] == ' ' ; i++) {
    }
    for ( ; i < n && p[i] >= '0' && p[i] <= '7' ; i++) {
        v=v*8+(p[i]-'0');
    }
    return(v);
}

/*
 * tarnext - the next regular file of a tar archive
 */
static INT
tarnext(struct dbszip *z, const CHAR *dir)
{
    UCHAR h[512];
    CHAR name[160], tmp[160];
    ULONG size, n;
    INT len, flag;
    UINT k;

    for ( ; ; ) {
        if (fread(h,1,512,z->fp) != 512 || h[0] == '\0') {
            return(0);                  /* the end                         */
        }
        if (!istar(h) || (h[124]&0x80) != 0) {
            return(-1);
        }
        flag=h[156];
        size=octnum(h+124,12);
        if (flag == '5') {              /* a folder: nothing to unpack     */
            continue;
        }
        if ((flag != '0' && flag != '\0') || h[345] != '\0'
         || size > DBS_ZMAXOUT) {
            return(-1);
        }
        break;
    }
    memcpy(name,h,100);
    name[100]='\0';
    len=(INT)strlen(name);
    if (len > 2 && name[0] == '.' && name[1] == '/') {
        memmove(name,name+2,len-1);
        len-=2;
    }
    if (strlen(dir) > 130 || !namefits(z,name,len)) {
        return(-1);
    }
    sprintf(tmp,"%sDBSUNZIP.TM2",dir);
    if ((z->out=fopen(tmp,"wb")) == NULL) {
        return(-1);
    }
    z->err=0;
    for (n=size ; n > 0 && !z->err ; n-=k) {
        k=n > DBS_ZWINDOW ? DBS_ZWINDOW : (UINT)n;
        if (fread(z->window,1,k,z->fp) != k
         || fwrite(z->window,1,k,z->out) != k) {
            z->err=1;
        }
    }
    if (fclose(z->out) != 0) {
        z->err=1;
    }
    z->out=NULL;
    if (!z->err && (size&511) != 0
     && fseek(z->fp,(LONG)(512-(size&511)),SEEK_CUR) != 0) {
        z->err=1;
    }
    if (z->err) {
        remove(tmp);
        return(-1);
    }
    return(dbsZipDeliver(dir,tmp,name));
}

/*
 * packnext - a gzip or compress file: a tar inside it, or one packet
 */
static INT
packnext(struct dbszip *z, const CHAR *dir)
{
    UCHAR h[512];
    INT n;

    if (z->left == 0 || strlen(dir) > 130) {
        return(0);
    }
    z->left=0;
    if (!unpackone(z,dir)) {
        return(-1);
    }
    fclose(z->fp);                      /* the unpacked copy is read next  */
    z->fp=fopen(z->tmp,"rb");
    if (z->fp == NULL) {
        return(-1);
    }
    n=(INT)fread(h,1,512,z->fp);
    if (n == 512 && istar(h)) {
        z->kind=DBS_KTAR;
        fseek(z->fp,0L,SEEK_SET);
        return(tarnext(z,dir));
    }
    fclose(z->fp);
    z->fp=NULL;
    n=(INT)strlen(z->base);
    if (!namefits(z,z->base,n)) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    n=dbsZipDeliver(dir,z->tmp,z->base);
    z->tmp[0]='\0';
    return(n);
}

INT
dbsZipNext(struct dbszip *z,  /* zip state */
           const CHAR *dir)   /* folder to unpack into (ends with a separator) */
{
    UCHAR h[46];
    CHAR name[13], tmp[160];
    ULONG crc, csize, usize, local;
    UINT method, flags, nlen;

    if (z->kind == DBS_KTAR) {
        return(tarnext(z,dir));
    }
    if (z->kind == DBS_KARC) {
        return(dbsArcNext(z,dir));
    }
    if (z->kind == DBS_KARJ) {
        return(dbsArjNext(z,dir));
    }
    if (z->kind == DBS_KLHA) {
        return(dbsLhaNext(z,dir));
    }
    if (z->kind == DBS_KZOO) {
        return(dbsZooNext(z,dir));
    }
    if (z->kind == DBS_KSQZ) {
        return(dbsSqzNext(z,dir));
    }
    if (z->kind == DBS_KHYP) {
        return(dbsHypNext(z,dir));
    }
    if (z->kind == DBS_KDWC) {
        return(dbsDwcNext(z,dir));
    }
    if (z->kind == DBS_KLIM) {
        return(dbsLimNext(z,dir));
    }
    if (z->kind == DBS_K7Z) {
        return(dbs7zNext(z,dir));
    }
#ifndef __MSDOS__
    if (z->kind == DBS_KRAR) {
        return(dbsRarNext(z,dir));
    }
#endif
    if (z->kind != DBS_KZIP) {
        return(packnext(z,dir));
    }
    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,z->dirpos,SEEK_SET) != 0
     || fread(h,1,46,z->fp) != 46 || get32(h) != 0x02014B50UL) {
        return(-1);
    }
    flags=get16(h+8);
    method=get16(h+10);
    crc=get32(h+16);
    csize=get32(h+20);
    usize=get32(h+24);
    nlen=get16(h+28);
    local=get32(h+42);
    z->dirpos+=46L+nlen+get16(h+30)+get16(h+32);
    z->left--;
    if ((flags&1) || (method != 0 && method != 8) || nlen > 12
     || usize > DBS_ZMAXOUT || fread(name,1,nlen,z->fp) != nlen
     || !namefits(z,name,(INT)nlen)) {
        return(-1);
    }
    name[nlen]='\0';
    if (fseek(z->fp,(LONG)local,SEEK_SET) != 0 || fread(h,1,30,z->fp) != 30
     || get32(h) != 0x04034B50UL
     || fseek(z->fp,(LONG)get16(h+26)+get16(h+28),SEEK_CUR) != 0) {
        return(-1);
    }
    sprintf(tmp,"%sDBSUNZIP.TMP",dir);
    if ((z->out=fopen(tmp,"wb")) == NULL) {
        return(-1);
    }
    z->total=0;
    z->crc=0xFFFFFFFFUL;
    z->wpos=0;
    z->obuf=z->window;
    z->osize=DBS_ZWINDOW;
    z->crc16=0;
    z->rle=0;
    z->inleft=-1;
    z->inpos=z->inlen=0;
    z->err=0;
    if (method == 8) {
        inflate_(z);
    }
    else if (csize != usize) {
        z->err=1;
    }
    else {
        for ( ; csize > 0 && !z->err ; csize--) {
            outbyte(z,inbyte(z));
        }
    }
    flush(z);
    if (fclose(z->out) != 0) {
        z->err=1;
    }
    z->out=NULL;
    if (z->err || (ULONG)z->total != usize
     || (z->crc^0xFFFFFFFFUL) != crc) {
        remove(tmp);
        return(-1);
    }
    return(dbsZipDeliver(dir,tmp,name));
}

/*
 * dbsZipWhat - name a file dbsZipOpen turned down, for the log
 */
const CHAR *
dbsZipWhat(const CHAR *path)
{
    static const struct {
        INT at;                         /* where the signature is          */
        INT len;
        const CHAR *sig;
        const CHAR *name;
    } kinds[]={
        {0,6,"Rar!\x1A\x07","RAR"},
        {7,7,"**ACE**","ACE"},
        {0,5,"\x91\x33HSC","HAP"},
        {0,4,"UC2\x1A","UC2"},
        {0,4,"MSCF","CAB"},
        {0,4,"HPAK","HPACK"},
        {0,3,"BZh","bzip2"},
        {0,6,"\xFD" "7zXZ\0","xz"},
        {0,2,"\x1F\x9D","compress, codes too wide"},
        {0,2,"\x1F\x8B","gzip, unknown flags"},
        {0,2,"PK","damaged ZIP"},
        {0,2,"\x60\xEA","damaged ARJ"}
    };
    UCHAR head[16];
    FILE *f;
    INT n, i;

    if ((f=fopen(path,"rb")) == NULL) {
        return("unreadable");
    }
    n=(INT)fread(head,1,sizeof(head),f);
    fclose(f);
    for (i=0 ; i < (INT)(sizeof(kinds)/sizeof(kinds[0])) ; i++) {
        if (n >= kinds[i].at+kinds[i].len
         && memcmp(head+kinds[i].at,kinds[i].sig,kinds[i].len) == 0) {
            return(kinds[i].name);
        }
    }
    return("unknown format");
}

VOID
dbsZipClose(struct dbszip *z)
{
    if (z->ext != NULL) {
#ifndef __MSDOS__
        if (z->kind == DBS_KRAR) {
            dbsRarFree(z);
        }
        else
#endif
        dbs7zFree(z);
    }
    if (z->fp != NULL) {
        fclose(z->fp);
        z->fp=NULL;
    }
    if (z->tmp[0] != '\0') {
        remove(z->tmp);
        z->tmp[0]='\0';
    }
    z->left=0;
}
