use anchor_lang::prelude::*;

declare_id!("SoLGuardBench010A1111111111111111111111111");

#[program]
pub mod pda_collision_insecure {
    use super::*;

    pub fn init_primary(_ctx: Context<InitPrimary>) -> Result<()> {
        Ok(())
    }

    pub fn init_secondary(_ctx: Context<InitSecondary>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitPrimary<'info> {
    #[account(mut, seeds = [b"global_pool"], bump)]
    pub primary_pool: Account<'info, PoolConfig>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct InitSecondary<'info> {
    #[account(mut, seeds = [b"global_pool"], bump)]
    pub secondary_pool: Account<'info, PoolConfig>,
    pub authority: Signer<'info>,
}

#[account]
pub struct PoolConfig {
    pub fee_bps: u16,
}
