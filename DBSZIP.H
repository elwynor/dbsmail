/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSZIP.H - unpacking zipped mail bundles                               *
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

#ifndef __DBSZIP_H
#define __DBSZIP_H

#include <stdio.h>
#include "DBSTYPES.H"

#define DBS_ZWINDOW   0x8000U
#define DBS_ZINBUF    1024
#ifdef __MSDOS__                        /* 16-bit: tables must stay small  */
#define DBS_ZBITS     13                /* widest LZW code we take (squash)*/
#else
#define DBS_ZBITS     16                /* compress(1) goes to 16          */
#endif

#define DBS_KZIP      1                 /* what dbsZipOpen found           */
#define DBS_KGZ       2                 /* gzip, maybe holding a tar       */
#define DBS_KZ        3                 /* Unix compress, maybe a tar      */
#define DBS_KTAR      4
#define DBS_KARC      5                 /* ARC, PKARC (PAK)                */
#define DBS_KARJ      6
#define DBS_KLHA      7
#define DBS_KZOO      8
#define DBS_KSQZ      9
#define DBS_KHYP      10
#define DBS_K7Z       11
#define DBS_KLIM      12
#define DBS_KDWC      13
#define DBS_KRAR      14                /* V10 and WG32 only               */
#define DBS_ZMAXOUT   (8L*1024L*1024L)  /* largest packet accepted         */

struct dbshuff {                        /* one Huffman code                */
    SHORT count[17];
    SHORT symbol[512];
};

struct dbszip {                         /* 50K or more: allocate it        */
    FILE *fp;
    const CHAR *stem;                   /* NULL: accept packets (.PKT);    */
                                 /* else only <stem>.nnn            */
    LONG dirpos;                        /* next central directory entry    */
    UINT left;                          /* members still to extract        */
    FILE *out;
    LONG total;                         /* bytes written for this member   */
    ULONG crc;
    ULONG bitbuf;
    INT bitcnt;
    UINT inpos, inlen;
    UINT wpos;
    INT err;
    struct dbshuff lit, dist;
    UCHAR inbuf[DBS_ZINBUF];
    UCHAR window[DBS_ZWINDOW];
    INT kind;                           /* DBS_K...                        */
    VOID *ext;                          /* what a format keeps (7z)        */
    INT maxbits, block;                 /* .Z header                       */
    CHAR base[40];                      /* name for a single packed file   */
    CHAR tmp[160];                      /* unpacked copy, removed on close */
    USHORT lzprefix[1U << DBS_ZBITS];
#ifndef __MSDOS__                       /* DOS borrows the window for these*/
    UCHAR lzsuffix[1U << DBS_ZBITS];
    UCHAR lzstack[(1U << DBS_ZBITS)+2];
#endif
    UCHAR *obuf;                        /* where decoded bytes collect     */
    UINT osize;                         /* ... and how many fit            */
    LONG inleft;                        /* bytes of input allowed, -1: all */
    INT crc16;                          /* 1: CRC-16 (ARC, LHA), else CRC-32 */
    INT rle;                            /* 1: undo 0x90 repeat counts      */
    INT rlestate;
    INT rlelast;
    SHORT sqnode[257][2];               /* ARC squeeze tree                */
    UCHAR arjhdr[2608];                 /* one ARJ header                  */
};

INT dbsZipOpen(struct dbszip *z, const CHAR *path);
INT dbsZipNext(struct dbszip *z, const CHAR *dir); /* 1 done, 0 end, -1   */
VOID dbsZipClose(struct dbszip *z);
const CHAR *dbsZipWhat(const CHAR *path); /* name of a refused file */

/* services for the decoders of the other archive formats (DBSARC.C ...)   */
INT dbsZipByte(struct dbszip *z);       /* next input byte, -1 at the end  */
VOID dbsZipPut(struct dbszip *z, INT c); /* one decoded byte (RLE if set)  */
INT dbsZipBegin(struct dbszip *z, const CHAR *dir); /* open the temp file  */
INT dbsZipEnd(struct dbszip *z);        /* flush, close; 1 if all went well*/
INT dbsZipFits(const struct dbszip *z, const CHAR *name, INT n);
INT dbsZipDeliver(const CHAR *dir, const CHAR *tmp, const CHAR *name);
INT dbsZipLzw(struct dbszip *z, INT maxbits, INT block);
UINT dbsZipCrc16(UINT crc, const UCHAR *p, UINT n);
ULONG dbsZipCrc32(ULONG crc, const UCHAR *p, UINT n);

/* DBSARC.C */
INT dbsArcNext(struct dbszip *z, const CHAR *dir);

/* DBSARJ.C */
INT dbsArjNext(struct dbszip *z, const CHAR *dir);
UINT dbsZipMsb(struct dbszip *z, INT n);   /* n bits, high bit first */
VOID dbsZipHufLz(struct dbszip *z, ULONG origsize, INT np, INT pbit, UINT dicsiz,
                INT spaces);

INT dbsZipMake(struct dbshuff *h, const UCHAR *length, INT n);
INT dbsZipDec(struct dbszip *z, const struct dbshuff *h, INT single);
INT dbsZipLens(struct dbszip *z, struct dbshuff *h, INT nn, INT nbit, INT special);
VOID dbsZipCopy(struct dbszip *z, UINT len, UINT dist, UINT dicsiz, INT spaces);

/* DBSLHA.C */
INT dbsLhaNext(struct dbszip *z, const CHAR *dir);

/* DBSPAK.C */
VOID dbsPakCrush(struct dbszip *z);
VOID dbsPakDistill(struct dbszip *z);

/* DBSRAR.C (not DOS) */
INT dbsRarNext(struct dbszip *z, const CHAR *dir);
VOID dbsRarFree(struct dbszip *z);

/* DBSSQZ.C */
INT dbsSqzNext(struct dbszip *z, const CHAR *dir);

/* DBSHYP.C */
INT dbsHypNext(struct dbszip *z, const CHAR *dir);

/* DBSDWC.C */
INT dbsDwcCheck(FILE *fp);
INT dbsDwcNext(struct dbszip *z, const CHAR *dir);

/* DBSLIM.C */
INT dbsLimNext(struct dbszip *z, const CHAR *dir);

/* DBS7Z.C */
INT dbs7zNext(struct dbszip *z, const CHAR *dir);
VOID dbs7zFree(struct dbszip *z);

/* DBSZOO.C */
INT dbsZooNext(struct dbszip *z, const CHAR *dir);

#endif
