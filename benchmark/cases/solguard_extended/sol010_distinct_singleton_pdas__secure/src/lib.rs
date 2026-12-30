use anchor_lang::prelude::*;

declare_id!("SoLGuardBench010B1111111111111111111111111");

#[program]
pub mod distinct_singletons_secure {
    use super::*;

    pub fn touch_config(_ctx: Context<TouchConfig>) -> Result<()> {
        Ok(())
    }

    pub fn touch_treasury(_ctx: Context<TouchTreasury>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct TouchConfig<'info> {
    #[account(mut, seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, ConfigState>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct TouchTreasury<'info> {
    #[account(mut, seeds = [b"treasury"], bump = treasury.bump)]
    pub treasury: Account<'info, TreasuryState>,
    pub authority: Signer<'info>,
}

#[account]
pub struct ConfigState {
    pub bump: u8,
}

#[account]
pub struct TreasuryState {
    pub bump: u8,
}
