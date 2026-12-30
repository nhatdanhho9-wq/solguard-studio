use anchor_lang::prelude::*;

declare_id!("SoLGuardBench002C1111111111111111111111111");

#[program]
pub mod inequality_trap_insecure {
    use super::*;

    pub fn reset_vault(ctx: Context<ResetVault>) -> Result<()> {
        ctx.accounts.target_vault.paused = true;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ResetVault<'info> {
    pub authority: Signer<'info>,
    #[account(mut)]
    pub target_vault: Account<'info, VaultConfig>,
    #[account(constraint = decoy.key() != target_vault.key())]
    pub decoy: Account<'info, DecoyAccount>,
    #[account(seeds = [b"role", decoy.key().as_ref(), authority.key().as_ref()], bump)]
    pub role_pda: Account<'info, RoleAccount>,
}

#[account]
pub struct VaultConfig {
    pub authority: Pubkey,
    pub paused: bool,
}

#[account]
pub struct DecoyAccount {
    pub tag: u8,
}

#[account]
pub struct RoleAccount {
    pub level: u8,
}
