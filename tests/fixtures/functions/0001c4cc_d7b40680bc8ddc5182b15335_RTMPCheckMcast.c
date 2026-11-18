// Function: RTMPCheckMcast
// Address:  0001c4cc
// Size:     304 bytes
// Calling:  unknown
// Params:   0

bool RTMPCheckMcast(int param_1,char *param_2,int param_3)

{
  undefined4 uVar1;
  uint uVar2;
  void *__s2;
  int iVar3;
  int iVar4;
  
  uVar2 = (uint)*(byte *)(param_3 + 0x20);
  iVar3 = param_1 + uVar2 * 0x3654;
  *(undefined4 *)(param_3 + 0x49c) = *(undefined4 *)(iVar3 + 0x13948);
  if ((byte)param_2[1] < 6) {
    return false;
  }
  if (*param_2 != -0x23) {
    if (*param_2 != '0') {
      return false;
    }
    iVar4 = *(int *)(iVar3 + 0x13948);
    iVar3 = 0;
    if (iVar4 - 8U < 2) {
      if (iVar4 == 8) {
        *(undefined4 *)(param_3 + 0x49c) = 6;
        iVar3 = 1;
      }
      else {
        iVar3 = 1;
        if (iVar4 == 9) {
          *(undefined4 *)(param_3 + 0x49c) = 7;
        }
      }
    }
    param_2 += 4;
    __s2 = (void *)(iVar3 * 0xff + param_1 + uVar2 * 0x3654 + 0x13a16);
    goto LAB_0001c5dc;
  }
  if (*(int *)(iVar3 + 0x13948) == 8) {
    uVar1 = 3;
LAB_0001c540:
    *(undefined4 *)(param_3 + 0x49c) = uVar1;
  }
  else if (*(int *)(iVar3 + 0x13948) == 9) {
    uVar1 = 4;
    goto LAB_0001c540;
  }
  param_2 += 8;
  __s2 = (void *)(param_1 + uVar2 * 0x3654 + 0x13a1a);
LAB_0001c5dc:
  iVar3 = memcmp(param_2,__s2,4);
  return iVar3 == 0;
}

