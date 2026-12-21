###############################################################################
#####  DBSMAIL.DLL  (inbound tossing only so far)            ####
###############################################################################
!include $(WGDEV)\src\gcrules.mak

VIRDIR = .\Dist\GCVIRDAT

DLLLIB = $(DLLLIB) wgserver.lib galgsbl.lib galme.lib
DEFILE =
PARSEOPTS = $(PARSEOPTS) -I. -DIS30

!if $(OS) == WG2
DLLLIB = $(DLLLIB) $(BORLAND)\lib\mathh.lib ${DOSEXT}\bc4\lib\phapi.lib
MATHDLL = $(DOSEXT)\bc4\lib\fpdmy
DEFILE = $(WGLIBDIR)\mathdef.def
!else
DLLLIB = $(DLLLIB) galtcpip.lib galdns.lib
PARSEOPTS = $(PARSEOPTS) -DIPSWITCH
!endif

!if $(OS) == WG2
RAROBJS =
!else
RAROBJS = \
     ${TEMPDIR}\dbsrar.obj \
     ${TEMPDIR}\dbsrar20.obj \
     ${TEMPDIR}\dbsrar29.obj \
     ${TEMPDIR}\dbsrar50.obj
!endif

OBJFILES = \
     ${TEMPDIR}\dbsmail.obj \
     ${TEMPDIR}\dbstoss.obj \
     ${TEMPDIR}\dbsrout.obj \
     ${TEMPDIR}\dbszip.obj \
     ${TEMPDIR}\dbsarc.obj \
     ${TEMPDIR}\dbsarj.obj \
     ${TEMPDIR}\dbslha.obj \
     ${TEMPDIR}\dbszoo.obj \
     ${TEMPDIR}\dbssqz.obj \
     ${TEMPDIR}\dbshyp.obj \
     ${TEMPDIR}\dbslim.obj \
     ${TEMPDIR}\dbsdwc.obj \
     ${TEMPDIR}\dbs7z.obj \
     $(RAROBJS) \
     ${TEMPDIR}\dbspak.obj \
     ${TEMPDIR}\dbsprot.obj \
     ${TEMPDIR}\dbscall.obj \
     ${TEMPDIR}\dbsutil.obj \
     ${TEMPDIR}\dbsedit.obj \
     ${TEMPDIR}\dbsfind.obj \
     ${TEMPDIR}\dbsnewnl.obj \
     ${TEMPDIR}\dbscrt.obj \

start:              \
     $(GCBUILD)     \
     dbsmail.dll

dbsmail.dll:        \
     $(OBJFILES)    \
     $(DLLLIB)      \
     $(DEFILE)
     $(LINK) $(LIBCMD) @&&|
$(PRODLL) ${MATHDLL} $(OBJFILES)
$(RUNDIR)\$&
$(RUNDIR)\$&
$(DLLLIB) $(LINKDLL)
$(DEFILE)
|
