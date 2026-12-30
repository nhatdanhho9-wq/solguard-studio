use anchor_lang::prelude::*;

declare_id!("SoLGuardBench002F1111111111111111111111111");

#[program]
pub mod address_binding_secure {
    use super::*;

    pub fn credit_treasury(ctx: Context<CreditTreasury>, fee: u64) -> Result<()> {
        ctx.accounts.treasury.collected_fees = ctx
            .accounts
            .treasury
            .collected_fees
            .checked_add(fee)
            .ok_or(error!(ErrorCode::ConstraintRaw))?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CreditTreasury<'info> {
    pub authority: Signer<'info>,
    #[account(seeds = [b"hub", authority.key().as_ref()], bump = hub.bump)]
    pub hub: Account<'info, HubState>,
    #[account(mut, address = hub.treasury)]
    pub treasury: Account<'info, TreasuryAccount>,
}

#[account]
pub struct HubState {
    pub treasury: Pubkey,
    pub bump: u8,
}

#[account]
pub struct TreasuryAccount {
    pub collected_fees: u64,
}
