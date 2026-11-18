// Function: RTMPDeFragmentDataFrame
// Address:  00087514
// Size:     1004 bytes
// Calling:  unknown
// Params:   0

typedef struct {
    int field_0x14;
    int field_0x1c;
    int field_0x20;
    uint field_0x24;
    short field_0x28;
    byte field_0x34;
    undefined4 field_0x68;
    undefined4 field_0x6c;
} _struct_param_2;

typedef struct {
    int field_0xe018;
    undefined4 field_0xe01c;
    undefined2 field_0xe020;
    undefined2 field_0xe022;
    undefined4 field_0xe024;
    undefined2 field_0xe028;
    undefined1 field_0xe02a;
    undefined1 field_0xe02b;
    undefined4 field_0xe030;
    undefined4 field_0xe034;
    byte field_0xe295;
    int field_0xe2a0;
} _struct_param_1;

typedef struct {
    byte field_0x1;
    byte field_0x16;
} _struct___src_00;

int RTMPDeFragmentDataFrame(int param_1,int param_2)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  uint __n;
  undefined4 uVar4;
  void *__src;
  void *pvVar5;
  int iVar6;
  size_t __n_00;
  uint uVar7;
  undefined4 uVar8;
  void *__src_00;
  undefined *puVar9;
  
  __n_00 = (size_t)((_struct_param_1 *)param_1)->field_0xe295;
  __src_00 = ((_struct_param_2 *)param_2)->field_0x1c;
  if (((_struct_param_1 *)param_1)->field_0xe2a0 == 2) {
    __n_00 = 0;
  }
  pvVar5 = ((_struct_param_2 *)param_2)->field_0x24;
  uVar8 = ((_struct_param_2 *)param_2)->field_0x20;
  __n = (uint)*(ushort *)(param_2 + 0x28);
  uVar7 = (int)pvVar5 - (int)__src_00 & 0xff;
  __src = ((_struct_param_2 *)param_2)->field_0x14;
  puVar9 = (undefined *)0x0;
  if ((((_struct_param_2 *)param_2)->field_0x34 - 1 & 0xff) < 0x4a) {
    puVar9 = &DAT_000faac8 + param_1 + (uint)*(byte *)(param_2 + 0x34) * 0xee8;
  }
  if (!(((_struct___src_00 *)__src_00)->field_0x16 & 0xf)) {
    bVar1 = false;
    if ((((_struct___src_00 *)__src_00)->field_0x1 & 4)) {
      pvVar5 = *(void **)(((_struct_param_1 *)param_1)->field_0xe018 + 0xa8);
      ((_struct_param_1 *)param_1)->field_0xe01c = __n + uVar7 + __n_00;
      memmove(pvVar5,__src,__n_00);
      memmove((void *)((int)pvVar5 + __n_00),__src_00,((_struct_param_1 *)param_1)->field_0xe01c - __n_00);
      ((_struct_param_1 *)param_1)->field_0xe020 =
           (ushort)*(byte *)((int)__src_00 + 0x17) << 4 |
           (ushort)(((_struct___src_00 *)__src_00)->field_0x16 >> 4);
      ((_struct_param_1 *)param_1)->field_0xe022 = ((_struct___src_00 *)__src_00)->field_0x16 & 0xf;
      ((_struct_param_1 *)param_1)->field_0xe028 = (ushort)*(byte *)(param_2 + 0x34);
      if ((puVar9 != (undefined *)0x0) && (*(int *)(puVar9 + 0x4a0) != 1)) {
        ((_struct_param_1 *)param_1)->field_0xe02a = 1;
        ((_struct_param_1 *)param_1)->field_0xe02b = (char)*(undefined4 *)(puVar9 + 0x4a0);
        uVar4 = ((_struct_param_2 *)param_2)->field_0x6c;
        ((_struct_param_1 *)param_1)->field_0xe030 = ((_struct_param_2 *)param_2)->field_0x68;
        ((_struct_param_1 *)param_1)->field_0xe034 = uVar4;
      }
    }
  }
  else {
    if ((((ushort)((ushort)*(byte *)((int)__src_00 + 0x17) << 4 |
                  (ushort)(((_struct___src_00 *)__src_00)->field_0x16 >> 4)) == ((_struct_param_1 *)param_1)->field_0xe020)
        && ((((_struct___src_00 *)__src_00)->field_0x16 & 0xf) == ((_struct_param_1 *)param_1)->field_0xe022 + 1)) &&
       (((puVar9 == (undefined *)0x0 ||
         ((((_struct_param_1 *)param_1)->field_0xe02a == '\0' ||
          ((uint)*(byte *)(param_1 + 0xe02b) != *(uint *)(puVar9 + 0x4a0))))) ||
        ((uVar2 = ((_struct_param_1 *)param_1)->field_0xe030 + 1, ((_struct_param_2 *)param_2)->field_0x68 == uVar2 &&
         (((_struct_param_2 *)param_2)->field_0x6c ==
          (uint)(uVar2 < ((_struct_param_1 *)param_1)->field_0xe030) + ((_struct_param_1 *)param_1)->field_0xe034)))))) {
      if (__n + ((_struct_param_1 *)param_1)->field_0xe01c <= __n_00 + 0x92a) {
        iVar6 = memcmp(pvVar5,&SNAP_802_1H,6);
        bVar1 = false;
        if (iVar6) {
          memmove((void *)(*(int *)(((_struct_param_1 *)param_1)->field_0xe018 + 0xa8) + ((_struct_param_1 *)param_1)->field_0xe01c)
                  ,pvVar5,__n);
          ((_struct_param_1 *)param_1)->field_0xe01c = __n + ((_struct_param_1 *)param_1)->field_0xe01c;
          ((_struct_param_1 *)param_1)->field_0xe022 = ((_struct___src_00 *)__src_00)->field_0x16 & 0xf;
          uVar4 = ((_struct_param_2 *)param_2)->field_0x6c;
          ((_struct_param_1 *)param_1)->field_0xe030 = ((_struct_param_2 *)param_2)->field_0x68;
          ((_struct_param_1 *)param_1)->field_0xe034 = uVar4;
          bVar1 = (((_struct___src_00 *)__src_00)->field_0x1 & 4) == 0;
        }
        goto LAB_00087828;
      }
      ((_struct_param_1 *)param_1)->field_0xe01c = 0;
      ((_struct_param_1 *)param_1)->field_0xe020 = 0;
      ((_struct_param_1 *)param_1)->field_0xe022 = 0;
      ((_struct_param_1 *)param_1)->field_0xe024 = 0;
      ((_struct_param_1 *)param_1)->field_0xe028 = 0;
      ((_struct_param_1 *)param_1)->field_0xe02b = 0;
      ((_struct_param_1 *)param_1)->field_0xe030 = 0;
      ((_struct_param_1 *)param_1)->field_0xe034 = 0;
      ((_struct_param_1 *)param_1)->field_0xe02a = 0;
    }
    else {
      ((_struct_param_1 *)param_1)->field_0xe01c = 0;
      ((_struct_param_1 *)param_1)->field_0xe020 = 0;
      ((_struct_param_1 *)param_1)->field_0xe022 = 0;
      ((_struct_param_1 *)param_1)->field_0xe024 = 0;
      ((_struct_param_1 *)param_1)->field_0xe028 = 0;
      ((_struct_param_1 *)param_1)->field_0xe02b = 0;
      ((_struct_param_1 *)param_1)->field_0xe030 = 0;
      ((_struct_param_1 *)param_1)->field_0xe034 = 0;
      ((_struct_param_1 *)param_1)->field_0xe02a = 0;
    }
    bVar1 = false;
  }
LAB_00087828:
  RTMPFreeNdisPacket(param_1,uVar8);
  iVar6 = 0;
  if (bVar1) {
    iVar3 = RTMP_AllocateFragPacketBuffer(param_1,0x800);
    if (!iVar3) {
      ((_struct_param_1 *)param_1)->field_0xe01c = 0;
      ((_struct_param_1 *)param_1)->field_0xe020 = 0;
      ((_struct_param_1 *)param_1)->field_0xe022 = 0;
      ((_struct_param_1 *)param_1)->field_0xe024 = 0;
      ((_struct_param_1 *)param_1)->field_0xe028 = 0;
      ((_struct_param_1 *)param_1)->field_0xe02b = 0;
      ((_struct_param_1 *)param_1)->field_0xe030 = 0;
      ((_struct_param_1 *)param_1)->field_0xe034 = 0;
      ((_struct_param_1 *)param_1)->field_0xe02a = 0;
    }
    else {
      iVar6 = ((_struct_param_1 *)param_1)->field_0xe018;
      ((_struct_param_1 *)param_1)->field_0xe018 = iVar3;
      iVar3 = *(int *)(iVar6 + 0xa8);
      ((_struct_param_2 *)param_2)->field_0x14 = iVar3;
      iVar3 += __n_00;
      ((_struct_param_2 *)param_2)->field_0x1c = iVar3;
      ((_struct_param_2 *)param_2)->field_0x24 = iVar3 + uVar7;
      uVar8 = ((_struct_param_1 *)param_1)->field_0xe01c;
      ((_struct_param_2 *)param_2)->field_0x20 = iVar6;
      ((_struct_param_2 *)param_2)->field_0x28 = ((short)uVar8 - (short)uVar7) - (short)__n_00;
    }
  }
  return iVar6;
}

