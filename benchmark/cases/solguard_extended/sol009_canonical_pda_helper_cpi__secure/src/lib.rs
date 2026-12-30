use anchor_lang::prelude::*;
use anchor_spl::token_2022::{transfer_checked, TransferChecked};
use anchor_spl::token_interface::{Mint, TokenAccount, TokenInterface};

declare_id!("SoLGuardBench009B1111111111111111111111111");

pub fn helper_signed_transfer_ok<'info>(
    vault_common: &Pubkey,
    vault_seed: &[u8],
    token_program: &Interface<'info, TokenInterface>,
    mint: &Box<InterfaceAccount<'info, Mint>>,
    authority: &AccountInfo<'info>,
    from: &Box<InterfaceAccount<'info, TokenAccount>>,
    to: &Box<InterfaceAccount<'info, TokenAccount>>,
    amount: u64,
) -> Result<()> {
    let (_, vault_pda_bump_seed) =
        Pubkey::find_program_address(&[vault_seed, vault_common.as_ref()], &crate::ID);
    transfer_checked(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            TransferChecked {
                authority: authority.to_account_info(),
                mint: mint.to_account_info(),
                from: from.to_account_info(),
                to: to.to_account_info(),
            },
            &[&[vault_seed, vault_common.as_ref(), &[vault_pda_bump_seed]]],
        ),
        amount,
        mint.decimals,
    )?;
    Ok(())
}
