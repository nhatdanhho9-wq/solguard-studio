use anchor_lang::prelude::*;
use anchor_spl::token_interface::TokenInterface;

declare_id!("SoLGuardBench004B1111111111111111111111111");

#[program]
pub mod mutated_ix_insecure {
    use super::*;

    pub fn mint_spoofed(ctx: Context<MutatedMint>, amount: u64, decimals: u8) -> Result<()> {
        let mut ix = spl_token_2022::instruction::mint_to_checked(
            ctx.accounts.token_program.to_account_info().key,
            ctx.accounts.payer.key,
            ctx.accounts.payer.key,
            ctx.accounts.payer.key,
            &[],
            amount,
            decimals,
        )?;
        ix.program_id = ctx.accounts.custom_target.key();
        anchor_lang::solana_program::program::invoke(&ix, &[])?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct MutatedMint<'info> {
    pub payer: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    /// CHECK: attacker-supplied override target
    pub custom_target: AccountInfo<'info>,
}
