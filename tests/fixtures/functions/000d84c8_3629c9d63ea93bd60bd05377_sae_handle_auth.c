// Function: sae_handle_auth
// Address:  000d84c8
// Size:     1496 bytes
// Calling:  unknown
// Params:   0

bool sae_handle_auth(undefined4 param_1,int param_2,int param_3,undefined4 param_4,
                    undefined4 param_5,short param_6,ushort param_7,undefined4 *param_8)

{
  byte bVar1;
  int *piVar2;
  int iVar3;
  int *piVar4;
  uint uVar5;
  uint uVar6;
  undefined4 uVar7;
  int iVar8;
  int iVar9;
  short local_68 [2];
  undefined4 local_64;
  size_t local_60;
  void *local_5c;
  undefined1 auStack_58 [40];
  uint local_30;
  
  local_30 = (uint)param_7;
  iVar9 = param_3 + 4;
  iVar8 = param_3 + 10;
  piVar2 = (int *)search_sae_instance(param_2,iVar9,iVar8);
  local_5c = (void *)0x0;
  local_60 = 0;
  local_64 = 0;
  if (piVar2 != (int *)0x0) {
    sae_clear_retransmit_timer(piVar2);
  }
  if (param_6 == 1) {
    if (!local_30) {
      if ((piVar2 == (int *)0x0) || (*piVar2 == 3)) {
        piVar4 = (int *)create_sae_instance(param_1,param_2,iVar9,iVar8,param_3 + 0x10,param_5);
        piVar4[0x3c] = (int)piVar2;
        if (piVar2 != (int *)0x0) {
          piVar2[0x3c] = (int)piVar4;
        }
        piVar2 = piVar4;
      }
      uVar5 = sae_parse_commit(param_2,piVar2,param_3,param_4,&local_5c,&local_60,0);
      if (uVar5 == 0x4d) {
        if (*piVar2) {
          if (*piVar2 == 1) {
            iVar3 = sae_check_big_sync(piVar2);
            if (iVar3) {
              *param_8 = 0;
              goto LAB_000d8a44;
            }
            iVar3 = *piVar2;
          }
          else {
            iVar3 = *piVar2;
          }
          if (iVar3 == 1) {
            sae_set_retransmit_timer(piVar2);
            iVar3 = *piVar2;
          }
          else {
            iVar3 = *piVar2;
          }
          if (iVar3 != 2) goto LAB_000d8848;
          goto LAB_000d8a8c;
        }
      }
      else {
        if (uVar5 == 0xffff) {
LAB_000d8a8c:
          sae_set_retransmit_timer(piVar2);
          *param_8 = 0;
          goto LAB_000d8a44;
        }
        if (!uVar5) {
LAB_000d8848:
          if ((local_5c == (void *)0x0) ||
             (iVar3 = sae_check_token(piVar2,local_5c,local_60), iVar3 != 0)) {
            if ((local_5c != (void *)0x0) || (iVar3 = sae_using_anti_clogging(param_2), iVar3 == 0))
            {
              uVar7 = 1;
              goto LAB_000d8964;
            }
            sae_build_token_req(param_1,piVar2,auStack_58,&local_64);
            uVar5 = 0x4c;
          }
          else {
            delete_sae_instance(piVar2);
            piVar2 = (int *)0x0;
            uVar5 = 1;
          }
          goto LAB_000d89a0;
        }
        if (*piVar2) {
          uVar6 = uVar5 - 1;
          goto LAB_000d89a4;
        }
      }
LAB_000d8988:
      local_30 = uVar5;
      delete_sae_instance(piVar2);
      piVar2 = (int *)0x0;
      uVar5 = local_30;
      goto LAB_000d89a0;
    }
    if (piVar2 == (int *)0x0) {
      *param_8 = 0;
      goto LAB_000d8a44;
    }
    iVar3 = *piVar2;
    if ((iVar3) && (iVar3 != 3)) {
      if (iVar3 == 2) {
        iVar8 = sae_check_big_sync(piVar2);
        if (iVar8) {
          *param_8 = 0;
          goto LAB_000d8a44;
        }
      }
      else {
        if (local_30 == 0x4c) {
          uVar5 = sae_parse_commit(param_2,piVar2,param_3,param_4,&local_5c,&local_60,1);
          uVar6 = uVar5 - 1;
          if (!uVar5) {
            if ((local_5c != (void *)0x0) && (local_60)) {
              os_alloc_mem(param_1,piVar2 + 0x1f);
              if ((void *)piVar2[0x1f] != (void *)0x0) {
                memset((void *)piVar2[0x1f],0,local_60);
                piVar2[0x20] = local_60;
                memmove((void *)piVar2[0x1f],local_5c,local_60);
                sae_send_auth_commit(param_1,piVar2);
              }
            }
            sae_set_retransmit_timer(piVar2);
            *param_8 = 0;
            goto LAB_000d8a44;
          }
          goto LAB_000d89a4;
        }
        if ((local_30 == 0x4d) &&
           (memmove(local_68,(void *)(param_3 + 0x1e),2), local_68[0] == (short)piVar2[0xb])) {
          bVar1 = *(char *)((int)piVar2 + 0x2f) + 1;
          *(byte *)((int)piVar2 + 0x2f) = bVar1;
          if ((1 < bVar1) ||
             (((*(char *)(param_2 + (uint)bVar1 + 0x48a8) == '\0' ||
               (iVar8 = sae_group_allowed(piVar2,param_2 + 0x48a8), iVar8 != 0)) ||
              (iVar8 = sae_prepare_commit(piVar2), iVar8 != 0)))) goto LAB_000d88f4;
          sae_send_auth_commit(param_1,piVar2);
        }
      }
      goto LAB_000d8a8c;
    }
LAB_000d88f4:
    delete_sae_instance(piVar2);
    piVar2 = (int *)0x0;
  }
  else {
    if (param_6 == 2) {
      if (piVar2 == (int *)0x0) {
        *param_8 = 0;
        goto LAB_000d8a44;
      }
      if (!*piVar2) {
        *param_8 = 0;
        goto LAB_000d8a44;
      }
      if (local_30) goto LAB_000d88f4;
      if ((*piVar2 - 2U < 2) && (uVar5 = sae_parse_confirm(piVar2,param_3,param_4), uVar5 != 0)) {
        if (*piVar2 == 3) {
          sae_check_big_sync(piVar2);
          *param_8 = 0;
          goto LAB_000d8a44;
        }
        goto LAB_000d8988;
      }
      uVar7 = 2;
LAB_000d8964:
      uVar5 = sae_sm_step(param_1,piVar2,uVar7);
      uVar6 = uVar5 - 1;
    }
    else {
      uVar5 = 0xe;
      if (piVar2 != (int *)0x0) goto LAB_000d8988;
LAB_000d89a0:
      uVar6 = uVar5 - 1;
    }
LAB_000d89a4:
    if ((uVar6 & 0xffff) < 0xfffe) {
      sae_send_auth(param_1,iVar9,iVar8,param_3 + 0x10,3,param_6,uVar5,auStack_58,local_64);
    }
    if (piVar2 != (int *)0x0) {
      if (*piVar2 == 3) {
        sae_dump_time(piVar2 + 0x23);
        BigInteger_dump_time();
        ecc_point_dump_time();
        *param_8 = piVar2 + 2;
        return true;
      }
      *param_8 = 0;
      goto LAB_000d8a44;
    }
  }
  *param_8 = 0;
LAB_000d8a44:
  return piVar2 != (int *)0x0;
}

