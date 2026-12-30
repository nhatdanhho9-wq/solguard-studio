use anchor_lang::prelude::*;

declare_id!("SoLGuardBench002D1111111111111111111111111");

#[program]
pub mod close_has_one_secure {
    use super::*;

    pub fn close_position(_ctx: Context<ClosePosition>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ClosePosition<'info> {
    #[account(mut, has_one = owner, close = owner)]
    pub position: Account<'info, PositionState>,
    #[account(mut)]
    pub owner: Signer<'info>,
}

#[account]
pub struct PositionState {
    pub owner: Pubkey,
    pub collateral: u64,
}
