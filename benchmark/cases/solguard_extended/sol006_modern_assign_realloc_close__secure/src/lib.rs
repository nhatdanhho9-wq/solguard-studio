use anchor_lang::prelude::*;

declare_id!("SoLGuardBench006B1111111111111111111111111");

#[program]
pub mod modern_close_secure {
    use super::*;

    pub fn close_order(ctx: Context<CloseOrder>) -> Result<()> {
        let order_info = ctx.accounts.order.to_account_info();
        let owner_info = ctx.accounts.owner.to_account_info();
        **owner_info.lamports.borrow_mut() = owner_info
            .lamports()
            .checked_add(order_info.lamports())
            .ok_or(error!(ErrorCode::ConstraintRaw))?;
        **order_info.lamports.borrow_mut() = 0;
        order_info.assign(&ctx.accounts.system_program.key());
        order_info.realloc(0, false)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CloseOrder<'info> {
    #[account(mut, has_one = owner)]
    pub order: Account<'info, OrderState>,
    #[account(mut)]
    pub owner: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[account]
pub struct OrderState {
    pub owner: Pubkey,
    pub size: u64,
}
