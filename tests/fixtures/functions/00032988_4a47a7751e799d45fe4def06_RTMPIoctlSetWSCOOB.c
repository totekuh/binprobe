// Function: RTMPIoctlSetWSCOOB
// Address:  00032988
// Size:     360 bytes
// Calling:  unknown
// Params:   0

undefined4 RTMPIoctlSetWSCOOB(int *param_1)

{
  size_t sVar1;
  int iVar2;
  char *param0;
  uint uVar3;
  undefined4 uVar4;
  uint uVar5;
  
  uVar5 = *(uint *)(*param_1 + 0x1c8);
  if (*(int *)(*param_1 + 0x1c4) == 0x400) {
    return 0x400;
  }
  Set_WscSetupLock_Proc(param_1,&_LC32);
  Set_AP_WscConfStatus_Proc(param_1,&_LC33);
  Set_AP_AuthMode_Proc(param_1,&_LC64);
  Set_AP_EncrypType_Proc(param_1,&_LC6);
  param0 = (char *)vmalloc(0x21);
  if (param0 != (char *)0x0) {
    memset(param0,0,0x21);
    uVar5 &= 0xff;
    snprintf(param0,0x21,"RalinkInitialAP%02X%02X%02X",
             (uint)*(byte *)((int)param_1 + uVar5 * 0x3654 + 0x13942),
             (uint)*(byte *)((int)param_1 + uVar5 * 0x3654 + 0x13943),
             (uint)*(byte *)(param_1 + uVar5 * 0xd95 + 0x4e51));
    Set_AP_SSID_Proc(param_1,param0);
    vfree(param0);
  }
  uVar3 = (uint)*(byte *)(*param_1 + 0x1c8);
  iVar2 = uVar3 * 0x3654;
  uVar5 = 0x40;
  if (1 < param_1[uVar3 * 0xd95 + 0x4e52] - 10U) {
    uVar5 = 0x41;
  }
  sVar1 = strlen("RalinkInitialAPxx1234");
  if (sVar1 < uVar5) {
    sVar1 = strlen("RalinkInitialAPxx1234");
    memmove((void *)((int)param_1 + iVar2 + 0x13c32),"RalinkInitialAPxx1234",sVar1);
    sVar1 = strlen("RalinkInitialAPxx1234");
    *(undefined1 *)((int)param_1 + sVar1 + iVar2 + 0x13c32) = 0;
    sVar1 = strlen("RalinkInitialAPxx1234");
    iVar2 = RT_CfgSetWPAPSKKey(param_1,"RalinkInitialAPxx1234",sVar1,
                               param_1 + uVar3 * 0xd95 + 0x4e7a,
                               *(undefined1 *)((int)param_1 + iVar2 + 0x13a09),
                               (int)param_1 + iVar2 + 0x13c73);
    uVar4 = 0;
    if (iVar2) {
      memset(param_1 + uVar3 * 0xd95 + 0x5aeb,0,0x40);
      param_1[uVar3 * 0xd95 + 0x5afb] = 0;
      sVar1 = strlen("RalinkInitialAPxx1234");
      param_1[uVar3 * 0xd95 + 0x5afb] = sVar1;
      memmove(param_1 + uVar3 * 0xd95 + 0x5aeb,"RalinkInitialAPxx1234",sVar1);
      uVar4 = 1;
    }
  }
  else {
    *(undefined1 *)((int)param_1 + iVar2 + 0x13c32) = 0;
    uVar4 = 0;
  }
  return uVar4;
}

