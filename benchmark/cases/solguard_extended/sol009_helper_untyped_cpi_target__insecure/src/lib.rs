use anchor_lang::prelude::*;
use anchor_spl::token::{self, Transfer};

declare_id!("SoLGuardBench009A1111111111111111111111111");

pub fn helper_signed_transfer<'info>(
    vault_common: &Pubkey,
    vault_seed: &[u8],
    token_program: &AccountInfo<'info>,
    from: &AccountInfo<'info>,
    to: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    amount: u64,
) -> Result<()> {
    let (_, vault_pda_bump_seed) =
        Pubkey::find_program_address(&[vault_seed, vault_common.as_ref()], &crate::ID);
    let cpi_ctx = CpiContext::new_with_signer(
        token_program.to_account_info(),
        Transfer {
            from: from.to_account_info(),
            to: to.to_account_info(),
            authority: authority.to_account_info(),
        },
        &[&[vault_seed, vault_common.as_ref(), &[vault_pda_bump_seed]]],
    );
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
