// 7zUpdate.h

#ifndef ZIP7_INC_7Z_UPDATE_H
#define ZIP7_INC_7Z_UPDATE_H

#include "../IArchive.h"

// #include "../../Common/UniqBlocks.h"

#include "7zCompressionMode.h"
#include "7zIn.h"

namespace NArchive {
namespace N7z {

/*
struct CTreeFolder
{
  UString Name;
  int Parent;
  CIntVector SubFolders;
  int UpdateItemIndex;
  int SortIndex;
  int SortIndexEnd;

  CTreeFolder(): UpdateItemIndex(-1) {}
};
*/

struct CUpdateItem
{
  int IndexInArchive;
  unsigned IndexInClient;
  
  UInt64 CTime;
  UInt64 ATime;
  UInt64 MTime;

  UInt64 Size;
  UString Name;
  /*
  bool IsAltStream;
  int ParentFolderIndex;
  int TreeFolderIndex;
  */

  // that code is not used in 9.26
  // int ParentSortIndex;
  // int ParentSortIndexEnd;

  UInt32 Attrib;
  
  bool NewData;
  bool NewProps;

  bool IsAnti;
  bool IsDir;

  bool AttribDefined;
  bool CTimeDefined;
  bool ATimeDefined;
  bool MTimeDefined;

  // bool ATime_WasReadByAnalysis;

  // int SecureIndex; // 0 means (no_security)

  bool HasStream() const { return !IsDir && !IsAnti && Size != 0; }
  // bool HasStream() const { return !IsDir && !IsAnti /* && Size != 0 */; } // for test purposes

  CUpdateItem():
      // ParentSortIndex(-1),
      // IsAltStream(false),
      IsAnti(false),
      IsDir(false),
      AttribDefined(false),
      CTimeDefined(false),
      ATimeDefined(false),
      MTimeDefined(false)
      // , ATime_WasReadByAnalysis(false)
      // SecureIndex(0)
      {}
  void SetDirStatusFromAttrib() { IsDir = ((Attrib & FILE_ATTRIBUTE_DIRECTORY) != 0); }

  // unsigned GetExtensionPos() const;
  // UString GetExtension() const;
};

struct CUpdateOptions
{
  const CCompressionMethodMode *Method;
  const CCompressionMethodMode *StoreMethod;  // [L001 / store_incompressible] 几乎不可压文件(q>=95%)改用此 Copy 方法; NULL=不启用
  const CCompressionMethodMode *PpmdMethod;   // [L002 / ppmd_text] 文本/日志(<64MB, 试压更小)改用此 PPMd 方法; NULL=不启用
  const CCompressionMethodMode *PpmdMethodLo; // [L009 / ppmd_order_lo] PPMd o5 备选; 1MB 探针 o5<o6 则用(prose 类双赢: 更快+更小); NULL=不启用
  const CCompressionMethodMode *FastMethod;   // [L006 / fast_repetitive] 超重复(q<5%)文件改用此 hc4+fb273 LZMA2(近免费 dt_c, ratio 中性); NULL=不启用
  const CCompressionMethodMode *BigMethod;    // [L007 / big_mc16] 大文件(≥64MB, 5%≤q<80%)改用此 bt4+mc16 LZMA2(+18%c, dr 损失<2pp); NULL=不启用
  const CCompressionMethodMode *PpmdBigLogMethod; // [L012 / ppmd_biglog] 超重复中型日志(q<5% & 64MB≤size<256MB)改用此 PPMd o8/mem64m(nginx_100M: dt_c+75%/dr+39% 双赢); NULL=不启用
  const CCompressionMethodMode *MediaFastMethod;  // [L017 / media_fast] 已压多媒体(头q∈[5,95)&≥64MB&多点2-of-3≥95%不可压)改用此 bt4:mc1:d1m(mp4: dt_c+50%/dr−0.005% 快速放弃); NULL=不启用
  const CCompressionMethodMode *ImgFastMethod;  // [L018 / img_fast] 已压图片(JPG magic FFD8)改用此 bt4:mc1:pb0:lc2(images: dt_c+30%/dr+0.01%/dt_d≥0 三赢); NULL=不启用
  const CCompressionMethodMode *HeaderMethod;
  bool UseFilters; // use additional filters for some files
  bool MaxFilter;  // use BCJ2 filter instead of BCJ
  int AnalysisLevel;

  UInt64 NumSolidFiles;
  UInt64 NumSolidBytes;
  bool SolidExtension;
  
  bool UseTypeSorting;
  
  bool RemoveSfxBlock;
  bool MultiThreadMixer;

  bool Need_CTime;
  bool Need_ATime;
  bool Need_MTime;
  bool Need_Attrib;
  // bool Need_Crc;

  CHeaderOptions HeaderOptions;

  CUIntVector DisabledFilterIDs;

  void Add_DisabledFilter_for_id(UInt32 id,
      const CUIntVector &enabledFilters)
  {
    if (enabledFilters.FindInSorted(id) < 0)
      DisabledFilterIDs.AddToUniqueSorted(id);
  }

  void SetFilterSupporting_ver_enabled_disabled(
      UInt32 compatVer,
      const CUIntVector &enabledFilters,
      const CUIntVector &disabledFilters)
  {
    DisabledFilterIDs = disabledFilters;
    if (compatVer < 2300) Add_DisabledFilter_for_id(k_ARM64, enabledFilters);
    if (compatVer < 2402) Add_DisabledFilter_for_id(k_RISCV, enabledFilters);
  }

  CUpdateOptions():
      Method(NULL),
      StoreMethod(NULL),  // [L001 / store_incompressible]
      PpmdMethod(NULL),   // [L002 / ppmd_text]
      PpmdMethodLo(NULL), // [L009 / ppmd_order_lo]
      FastMethod(NULL),   // [L006 / fast_repetitive]
      BigMethod(NULL),    // [L007 / big_mc16]
      PpmdBigLogMethod(NULL), // [L012 / ppmd_biglog]
      MediaFastMethod(NULL), // [L017 / media_fast]
      ImgFastMethod(NULL), // [L018 / img_fast]
      HeaderMethod(NULL),
      UseFilters(false),
      MaxFilter(false),
      AnalysisLevel(-1),
      NumSolidFiles((UInt64)(Int64)(-1)),
      NumSolidBytes((UInt64)(Int64)(-1)),
      SolidExtension(false),
      UseTypeSorting(true),
      RemoveSfxBlock(false),
      MultiThreadMixer(true),
      Need_CTime(false),
      Need_ATime(false),
      Need_MTime(false),
      Need_Attrib(false)
      // , Need_Crc(true)
  {
    DisabledFilterIDs.Add(k_RISCV);
  }
};

HRESULT Update(
    DECL_EXTERNAL_CODECS_LOC_VARS
    IInStream *inStream,
    const CDbEx *db,
    CObjectVector<CUpdateItem> &updateItems,
    // const CObjectVector<CTreeFolder> &treeFolders, // treeFolders[0] is root
    // const CUniqBlocks &secureBlocks,
    ISequentialOutStream *seqOutStream,
    IArchiveUpdateCallback *updateCallback,
    const CUpdateOptions &options);
}}

#endif
