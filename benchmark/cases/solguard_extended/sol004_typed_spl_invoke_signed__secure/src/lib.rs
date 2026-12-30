use anchor_lang::prelude::*;
use anchor_spl::token_interface::TokenInterface;

declare_id!("SoLGuardBench004C1111111111111111111111111");

#[program]
pub mod typed_spl_invoke_secure {
    use super::*;

    pub fn mint_verified(ctx: Context<VerifiedMint>, amount: u64, decimals: u8) -> Result<()> {
        let signer_seeds: &[&[&[u8]]] = &[&[
            b"minter",
            ctx.accounts.authority.key.as_ref(),
            &[ctx.accounts.minter.bump],
        ]];
        let ix = spl_token_2022::instruction::mint_to_checked(
            ctx.accounts.token_program.to_account_info().key,
            ctx.accounts.minter.to_account_info().key,
            ctx.accounts.minter.to_account_info().key,
            ctx.accounts.minter.to_account_info().key,
            &[],
            amount,
            decimals,
        )?;
        anchor_lang::solana_program::program::invoke_signed(&ix, &[], signer_seeds)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VerifiedMint<'info> {
    pub authority: Signer<'info>,
    #[account(mut, seeds = [b"minter", authority.key().as_ref()], bump = minter.bump)]
    pub minter: Account<'info, MinterPda>,
    pub token_program: Interface<'info, TokenInterface>,
}

#[account]
pub struct MinterPda {
    pub bump: u8,
}
