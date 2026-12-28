use anchor_lang::prelude::*;
#[program]
pub mod pda_nobump_secure {
    use super::*;
    pub fn touch(ctx: Context<TouchPda>) -> Result<()> {
        let _ = &ctx.accounts.vault;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct TouchPda<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump = vault.bump)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub bump: u8 }
